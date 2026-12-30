package shell

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/syntax"
)

func TestAnsiCQuotes(t *testing.T) {
	for in, want := range map[string]string{
		`a\x6db`: "amb", `\155`: "m", `\u002e`: ".", `\U0000002eenv`: ".env", `\n\t\\\'`: "\n\t\\'",
		`\e[0m`: "\x1b[0m", `\x`: `\x`, `\xg`: `\xg`, `a\`: `a\`, `\0`: "\x00", `\1012`: "A2",
	} {
		if got := ansiC(in); got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestBraces(t *testing.T) {
	for in, want := range map[string]string{
		`x{b,c}y`: "xby xcy", `{a,b}{1,2}`: "a1 a2 b1 b2", `{a,{b,c}}`: "a b c", `{1..4}`: "1 2 3 4",
		`{c..a}`: "c b a", `{x}`: "{x}", `x`: "x", `{a,b`: "{a,b", `"{a,b}"`: "{a,b}",
	} {
		file, err := syntax.NewParser().Parse(strings.NewReader("x "+in), "")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, w := range braces(file.Stmts[0].Cmd.(*syntax.CallExpr).Args[1:]) {
			s, _ := Literal(w)
			got = append(got, s)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestMissingWordIsEmpty(t *testing.T) {
	if got := (Line{}).Expand(nil); len(got) != 1 || got[0] != "" {
		t.Errorf("got %q", got)
	}
}
