package core

import "sync"

// SessionState is what the protection remembers about one agent session
// between its actions. The zero value is the strictest state: a module that
// gets it must act as if nothing was ever allowed for the session and, once
// taint exists, as if the session were tainted.
type SessionState struct {
	// Known is true when the state was kept since the session started. A
	// state that was lost (expired, deleted) or never written is not known.
	Known bool
}

// SessionStore keeps session states between hook calls.
type SessionStore interface {
	// Start records the start of a session. A fresh session gets a known,
	// empty state; a resumed one keeps what was stored, and when nothing was
	// stored its state stays unknown, that is, the strictest.
	Start(host, id string, resumed bool) error
	// Load returns the state of a session, or the zero (strictest) state
	// when there is none.
	Load(host, id string) (SessionState, error)
}

// MemoryStore is a SessionStore in memory, for tests and as the reference
// for the rules every store follows.
type MemoryStore struct {
	mu     sync.Mutex
	states map[string]SessionState
}

func key(host, id string) string { return host + "\x00" + id }

// Start implements SessionStore.
func (s *MemoryStore) Start(host, id string, resumed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.states == nil {
		s.states = map[string]SessionState{}
	}
	if resumed {
		// A stored state stays as it is; when nothing survived, the session
		// stays unknown rather than starting clean.
		return nil
	}
	s.states[key(host, id)] = SessionState{Known: true}
	return nil
}

// Forget drops a session's state, as expiry would.
func (s *MemoryStore) Forget(host, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.states, key(host, id))
}

// Load implements SessionStore.
func (s *MemoryStore) Load(host, id string) (SessionState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.states[key(host, id)], nil
}
