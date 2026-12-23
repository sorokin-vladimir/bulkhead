//go:build unix

package secrets

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/sorokin-vladimir/bulkhead/internal/core"
)

// Password managers can serve a dotenv file through a pipe: reading it waits
// for them, and nobody may be there.
func TestNamedPipeIsSkipped(t *testing.T) {
	set := project(t, map[string]string{"secrets/word": "word-Pass2"})
	if err := syscall.Mkfifo(filepath.Join(set.Root(), "prod.env"), 0o600); err != nil {
		t.Skip("no named pipes here:", err)
	}
	trace := &core.Trace{}
	done := make(chan int, 1)
	go func() {
		found, _ := Secrets(set, false, trace)
		done <- len(found)
	}()
	select {
	case n := <-done:
		if n != 1 || trace.Sources[0].Skipped != skippedNotAFile {
			t.Errorf("got %d values, %+v", n, trace.Sources)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading waits on the pipe")
	}
}
