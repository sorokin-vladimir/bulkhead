package core

import (
	"errors"
	"testing"
)

type fixed struct {
	name string
	d    Decision
}

func (f fixed) Name() string           { return f.name }
func (f fixed) Decide(Action) Decision { return f.d }

func TestStrictestOrder(t *testing.T) {
	allow := Decision{Verdict: Allow, Reason: "a"}
	ask := Decision{Verdict: Ask, Reason: "first ask"}
	ask2 := Decision{Verdict: Ask, Reason: "second ask"}
	deny := Decision{Verdict: Deny, Reason: "d"}
	cases := []struct {
		name string
		in   []Decision
		want Decision
	}{
		{"nothing allows", nil, Decision{}},
		{"ask over allow", []Decision{allow, ask}, ask},
		{"deny over ask", []Decision{ask, deny, allow}, deny},
		{"first of equals", []Decision{ask, ask2}, ask},
	}
	for _, tc := range cases {
		if got := Strictest(tc.in...); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestEngineFillsModuleName(t *testing.T) {
	e := Engine{Modules: []Module{
		fixed{"a", Decision{Verdict: Allow}},
		fixed{"b", Decision{Verdict: Ask, Rule: "r", Reason: "why"}},
	}}
	got := e.Decide(Action{Kind: Command, Command: "x"})
	if got.Verdict != Ask || got.Module != "b" || got.Rule != "r" {
		t.Errorf("got %+v", got)
	}
	if got := (Engine{}).Decide(Action{}); got.Verdict != Allow {
		t.Errorf("no modules must allow, got %+v", got)
	}
}

type upper struct{ fixed }

func (upper) Filter(_ Action, out any) (any, bool, error) {
	s, _ := out.(string)
	if s == "" {
		return out, false, nil
	}
	return "[" + s + "]", true, nil
}

type broken struct{ fixed }

func (broken) Filter(Action, any) (any, bool, error) { return nil, false, errors.New("boom") }

func TestEngineChainsFilters(t *testing.T) {
	e := Engine{Modules: []Module{upper{fixed{name: "u"}}, fixed{name: "plain"}, upper{fixed{name: "v"}}}}
	out, changed, err := e.Filter(Action{}, "x")
	if err != nil || !changed || out != "[[x]]" {
		t.Errorf("got %v %v %v", out, changed, err)
	}
	if _, _, err := (Engine{Modules: []Module{broken{}}}).Filter(Action{}, "x"); err == nil {
		t.Error("a filter error must surface, so the hook fails closed")
	}
}

func TestLostSessionStateIsStrictest(t *testing.T) {
	s := &MemoryStore{}
	if st, _ := s.Load("claude", "never-started"); st.Known {
		t.Error("a session with no state must be unknown")
	}
	if err := s.Start("claude", "a", false); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Load("claude", "a"); !st.Known {
		t.Error("a fresh session has a known state")
	}
	if err := s.Start("claude", "a", true); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Load("claude", "a"); !st.Known {
		t.Error("resuming keeps a stored state")
	}
	s.Forget("claude", "a")
	if err := s.Start("claude", "a", true); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Load("claude", "a"); st.Known {
		t.Error("a resumed session whose state was lost must stay unknown, the strictest")
	}
	if (SessionState{}).Known {
		t.Error("the zero state must be the strictest")
	}
}
