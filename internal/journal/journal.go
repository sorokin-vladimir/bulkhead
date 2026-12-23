// Package journal keeps the record of what the protection decided: the asks
// and denials of each agent session, what came of each ask, and how many
// calls went through. One JSONL file per session, so parallel sessions never
// share a file, and every write is one append: a hook is a short process
// that must not read the whole record to add a line.
package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

// Record is one line of a session file.
type Record struct {
	Time    time.Time `json:"ts"`
	Host    string    `json:"host"`
	Session string    `json:"session"`
	// Event is "deny", "ask", "ask-outcome", "ignored" or "details".
	Event  string `json:"event"`
	Module string `json:"module,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
	Tool   string `json:"tool,omitempty"`
	// Target is the command or the paths, with secret values masked.
	Target string `json:"target,omitempty"`
	// Call ties an ask to its outcome.
	Call string `json:"call,omitempty"`
	// Sent is what the host got when it differs from the decision: an ask
	// a host cannot show becomes a deny or an allow.
	Sent string `json:"sent,omitempty"`
	// Outcome of an ask: "ran".
	Outcome string `json:"outcome,omitempty"`
	// Keys of project config entries that had no effect.
	Keys []string `json:"keys,omitempty"`
	// Details is set in the "details" records of the verbose journal.
	Details *Details `json:"details,omitempty"`
}

// Details is how one hook call went. Like core.Trace, it never holds anything
// from the content of a file, a command or an output.
type Details struct {
	Hook     string          `json:"hook"`
	TookMS   float64         `json:"took_ms"`
	Replaced []core.Replaced `json:"replaced,omitempty"`
	// Files is given only when it differs from the last one of the session.
	Files []core.Source `json:"files,omitempty"`
	// Problem is a fixed code, never an error text: that may quote content.
	Problem string `json:"problem,omitempty"`
}

// Journal writes the records of one session.
type Journal struct {
	dir     string
	host    string
	session string
	now     func() time.Time
}

// Dir is the journal folder under the person's state directory.
func Dir(stateDir string) string { return filepath.Join(stateDir, "bulkhead", "log") }

var unsafeChars = regexp.MustCompile(`[^A-Za-z0-9_-]`)

// Open returns the journal of a session. A call without a session id goes
// to one file per host and day.
func Open(dir, host, session string, now func() time.Time) Journal {
	if now == nil {
		now = time.Now
	}
	session = unsafeChars.ReplaceAllString(session, "_")
	if session == "" {
		session = "nosession-" + now().UTC().Format("20060102")
	}
	return Journal{dir: dir, host: host, session: session, now: now}
}

// path is the session file, found by host and session, or named now.
func (j Journal) path(ext string) string {
	suffix := "-" + j.host + "-" + j.session + ext
	if matches, _ := filepath.Glob(filepath.Join(j.dir, "*"+suffix)); len(matches) > 0 {
		sort.Strings(matches)
		return matches[0]
	}
	return filepath.Join(j.dir, j.now().UTC().Format("2006-01-02T1504")+suffix)
}

func (j Journal) append(r Record) error {
	r.Time, r.Host, r.Session = j.now().UTC(), j.host, j.session
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return appendTo(j.path(".jsonl"), append(line, '\n'))
}

func appendTo(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// CallID names a tool call so its ask and its outcome meet: the host's id
// when it gives one, else a hash of the tool and its input.
func CallID(hostID, tool string, input any) string {
	if hostID != "" {
		return unsafeChars.ReplaceAllString(hostID, "_")
	}
	data, _ := json.Marshal(input)
	sum := sha256.Sum256(append([]byte(tool+"\x00"), data...))
	return hex.EncodeToString(sum[:8])
}

// Decision records an ask or a denial. sent is what the host got; target is
// already masked. An ask leaves a marker its outcome looks for.
func (j Journal) Decision(a core.Action, d core.Decision, sent core.Verdict, target, call string) error {
	r := Record{Event: d.Verdict.String(), Module: d.Module, Rule: d.Rule, Reason: d.Reason, Tool: a.Tool, Target: target, Call: call}
	if sent != d.Verdict {
		r.Sent = sent.String()
	}
	if err := j.append(r); err != nil {
		return err
	}
	if d.Verdict == core.Ask && sent == core.Ask {
		return appendTo(j.pending(call), nil)
	}
	return nil
}

func (j Journal) pending(call string) string {
	return filepath.Join(j.dir, "pending", j.host+"-"+j.session+"-"+call)
}

// Ran records that a call went ahead. Only a call that was asked about gets
// a line: the person said yes.
func (j Journal) Ran(call string) error {
	marker := j.pending(call)
	if _, err := os.Stat(marker); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := os.Remove(marker); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return j.append(Record{Event: "ask-outcome", Call: call, Outcome: "ran"})
}

// Allowed counts one call that went through: one byte, never what it was.
func (j Journal) Allowed() error {
	return appendTo(j.path(".allow"), []byte{'.'})
}

// Ignored records project config entries that had no effect.
func (j Journal) Ignored(keys []string) error {
	if len(keys) == 0 {
		return nil
	}
	return j.append(Record{Event: "ignored", Keys: keys})
}

// Verbose records how one hook call went. The list of files is the same on
// most calls, so it is written only when it changed: a mark next to the
// session file remembers the last one.
func (j Journal) Verbose(tool, call string, d Details) error {
	if len(d.Files) > 0 {
		list, err := json.Marshal(d.Files)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(list)
		mark, path := hex.EncodeToString(sum[:]), j.path(".files")
		if last, err := os.ReadFile(path); err == nil && string(last) == mark {
			d.Files = nil
		} else if err := os.MkdirAll(j.dir, 0o700); err != nil {
			return err
		} else if err := os.WriteFile(path, []byte(mark), 0o600); err != nil {
			return err
		}
	}
	return j.append(Record{Event: "details", Tool: tool, Call: call, Details: &d})
}

// Session is what the journal holds of one session.
type Session struct {
	// Path is the file with the records, empty when only allowed calls were
	// counted.
	Path    string
	Host    string
	ID      string
	Started time.Time
	Changed time.Time
	Allowed int
}

var sessionName = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{4})-([a-z]+)-(.+)\.(jsonl|allow)$`)

// Sessions lists the sessions, newest change first. The files of a session
// are named by the minute each was started in, so only the host and the id
// tell that they belong together.
func Sessions(dir string) ([]Session, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Session
	index := map[[2]string]int{}
	// The entries come sorted by name, so the earliest file is the first.
	for _, e := range entries {
		m := sessionName.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		key := [2]string{m[2], m[3]}
		i, ok := index[key]
		if !ok {
			started, _ := time.Parse("2006-01-02T1504", m[1])
			i = len(out)
			index[key] = i
			out = append(out, Session{Host: m[2], ID: m[3], Started: started})
		}
		s := &out[i]
		if m[4] == "allow" {
			s.Allowed += int(info.Size())
		} else if s.Path == "" {
			s.Path = filepath.Join(dir, e.Name())
		}
		if info.ModTime().After(s.Changed) {
			s.Changed = info.ModTime()
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Changed.After(out[k].Changed) })
	return out, nil
}

// Read parses a session file. A broken line, such as one cut short by a
// crash, is skipped.
func Read(path string) ([]Record, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Record
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r Record
		if json.Unmarshal([]byte(line), &r) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

// Clean removes files older than maxAge, then the oldest ones until the
// folder holds at most maxBytes.
func Clean(dir string, maxAge time.Duration, maxBytes int64, now time.Time) error {
	type file struct {
		path string
		size int64
		mod  time.Time
	}
	var files []file
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			// A parallel hook removed it in between.
			return nil
		} else if err != nil {
			return err
		}
		files = append(files, file{p, info.Size(), info.ModTime()})
		return nil
	})
	if err != nil {
		return err
	}
	sort.Slice(files, func(i, k int) bool { return files[i].mod.Before(files[k].mod) })
	var total int64
	for _, f := range files {
		total += f.size
	}
	for _, f := range files {
		if now.Sub(f.mod) <= maxAge && total <= maxBytes {
			break
		}
		if err := os.Remove(f.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("clean the journal: %w", err)
		}
		total -= f.size
	}
	return nil
}
