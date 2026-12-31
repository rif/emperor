package main

import (
	"os/exec"
	"strings"
	"testing"
)

func text(name string) Param {
	return Param{Name: name, Label: name, Type: "text", Pattern: ".*", AllowDash: true}
}

// Whatever a user types must reach the program as one unchanged argument.
func TestValuesStayOneArgument(t *testing.T) {
	c := Command{Template: `printf '[%s]' {x} "a b" pre{x}post`, Params: []Param{text("x")}}
	for _, shell := range []string{"sh", "bash", "zsh", "fish", "dash"} {
		if _, err := exec.LookPath(shell); err != nil {
			continue
		}
		for _, v := range []string{"plain", "a b", "$(id)", "`id`", `'; id; '`, `\'; id #`, `\`, `\\`, `a\`, `"`, "*", "~", "-n", "!!", "é", "{x}", "$HOME", "a&b|c>d<e"} {
			line, err := c.render(func(string) string { return v })
			if err != nil {
				t.Fatalf("%q: %v", v, err)
			}
			out, err := exec.Command(shell, "-c", line).CombinedOutput()
			if want := "[" + v + "][a b][pre" + v + "post]"; err != nil || string(out) != want {
				t.Errorf("%s: %q gave %q, want %q (%v)\n%s", shell, v, out, want, err, line)
			}
		}
	}
}

func TestTemplates(t *testing.T) {
	for tpl, ok := range map[string]bool{
		`cat {x}`:                        true,
		`cat {x} | awk '{print}' | head`: true,
		`echo ${HOME} {x}`:               true,
		`echo $(basename {x})`:           true,
		`echo "a $HOME" {x}`:             true,
		`echo 'it'\''s' {x}`:             true,
		`echo '{x}'`:                     false,
		`echo "{x}"`:                     false,
		`echo ${x}`:                      false,
		`echo \{x} {y}`:                  false,
		`echo \{x}`:                      false, // literal, so x is unused
		"echo `ls {x}`":                  false,
		`echo "$(echo "{x}")"`:           false,
		`echo $'it\'s {x}'`:              false,
		`echo $(( {x} ))`:                false,
		`echo $[ {x} ]`:                  false,
		`echo {x} "unclosed`:             false,
		"echo # don't\necho '{x}'":       false,
		`[[ {x} -eq 1 ]]`:                false,
		`[ {x} -eq 1 ]`:                  true,
		`true; let {x}`:                  false,
		`eval echo {x}`:                  false,
		`outlet {x}`:                     true,
		`echo hello`:                     false, // x is unused
		`echo {x} {unknown}`:             false,
	} {
		c := Command{Template: tpl, Params: []Param{text("x")}}
		if _, err := c.parse(); (err == nil) != ok {
			t.Errorf("%s: got error %v, want ok=%v", tpl, err, ok)
		}
	}
	plain := Command{Template: "echo `date` $(( 1 + 1 ))"}
	if _, err := plain.parse(); err != nil {
		t.Errorf("without parameters anything goes: %v", err)
	}
}

func TestCheck(t *testing.T) {
	file := Param{Type: "text", Pattern: `/var/log/[a-z]+\.log|short`}
	num := Param{Type: "number", Min: -5, Max: 10}
	choice := Param{Type: "choice", Choices: []string{"--all", "b"}}
	fixed := Param{Type: "fixed", Value: "always"}
	for _, tc := range []struct {
		p       Param
		in, out string
		ok      bool
	}{
		{file, "/var/log/a.log", "/var/log/a.log", true},
		{file, "/var/log/a.log; id", "", false},
		{file, "x/var/log/a.log", "", false},
		{file, "shorter", "", false},
		{file, "short\n", "", false},
		{file, "", "", false},
		{Param{Type: "text", Pattern: ".*"}, "-rf", "", false},
		{Param{Type: "text", Pattern: ".*"}, "a\nb", "", false},
		{Param{Type: "text", Pattern: ".*"}, strings.Repeat("a", maxValue+1), "", false},
		{num, " +7 ", "7", true}, {num, "-5", "-5", true}, {num, "11", "", false}, {num, "1;id", "", false},
		{choice, "--all", "--all", true}, {choice, "c", "", false},
		{fixed, "tampered", "always", true},
	} {
		got, err := tc.p.check(tc.in)
		if got != tc.out || (err == nil) != tc.ok {
			t.Errorf("%s %q: got %q, %v", tc.p.Type, tc.in, got, err)
		}
	}
	bad := Command{Name: "n", SSHUser: "root", TimeoutSeconds: 1, Template: "echo {x}",
		Params: []Param{{Name: "x", Type: "text", Pattern: `a)|(?:.*`}}}
	if bad.validate() == nil {
		t.Error("a pattern must not be able to escape its anchors")
	}
}
