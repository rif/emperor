package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/uptrace/bun"
)

type Command struct {
	bun.BaseModel `bun:"table:commands"`

	ID             int64 `bun:",pk,autoincrement"`
	Name           string
	Description    string
	Template       string
	SSHUser        string `bun:"ssh_user"`
	TimeoutSeconds int
	Params         []Param `bun:"type:jsonb"`
}

// Param is a {name} placeholder in a command's template.
type Param struct {
	Name      string   `json:"name"`
	Label     string   `json:"label"`
	Hint      string   `json:"hint,omitempty"`
	Type      string   `json:"type"`                 // fixed, choice, number or text
	Value     string   `json:"value,omitempty"`      // fixed
	Choices   []string `json:"choices,omitempty"`    // choice
	Min       int64    `json:"min,omitempty"`        // number
	Max       int64    `json:"max,omitempty"`        // number
	Pattern   string   `json:"pattern,omitempty"`    // text: the whole value must match
	AllowDash bool     `json:"allow_dash,omitempty"` // text: may start with "-", so it can add options
}

const maxValue = 1000

var (
	paramName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,30}$`)
	sshUser   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	// These run or evaluate their arguments as code, so quoting does not help.
	evaluates = regexp.MustCompile(`(^|[\s;|&(])(eval|let|declare|typeset)\s`)
	// A backslash is kept outside the quotes too, because some shells (fish) treat it specially inside them.
	quoter = strings.NewReplacer(`'`, `'\''`, `\`, `'\\'`)
)

func shellQuote(s string) string { return "'" + quoter.Replace(s) + "'" }

// piece is literal shell text or, when param is set, a placeholder.
type piece struct {
	text  string
	param *Param
}

// parse splits the template into pieces and refuses placeholders where quoting would not protect the shell.
func (c *Command) parse() ([]piece, error) {
	if strings.TrimSpace(c.Template) == "" || len(c.Template) > 4000 {
		return nil, userError("Please enter a command of up to 4000 characters.")
	}
	if strings.ContainsFunc(c.Template, unicode.IsControl) || !utf8.ValidString(c.Template) {
		return nil, userError("The command must be a single line. For longer scripts, put a script on the host and run that.")
	}
	var pieces []piece
	used := map[string]bool{}
	t, start, quote := c.Template, 0, byte(0)
	var risky string // the first construct that breaks quoting, if any
	for i := 0; i < len(t); i++ {
		rest := t[i:]
		switch {
		case quote == '\'':
			if t[i] == '\'' {
				quote = 0
			}
		case t[i] == '\\':
			i++
			continue
		case t[i] == '`':
			risky = "backquotes"
		case strings.HasPrefix(rest, "$'"):
			risky = "$'…'"
		case strings.HasPrefix(rest, "(("), strings.HasPrefix(rest, "$["):
			risky = "shell arithmetic"
		case strings.HasPrefix(rest, "[["): // its -eq and friends evaluate values as arithmetic, which can run code
			risky = "[[ … ]] (use [ … ] instead)"
		case quote == '"' && (strings.HasPrefix(rest, "$(") || strings.HasPrefix(rest, "${")):
			risky = "$(…) or ${…} inside double quotes"
		case t[i] == '"':
			quote ^= '"'
		case t[i] == '\'' && quote == 0:
			quote = '\''
		}
		if t[i] != '{' {
			continue
		}
		name, _, ok := strings.Cut(t[i+1:], "}")
		if !ok || !paramName.MatchString(name) {
			continue
		}
		n := slices.IndexFunc(c.Params, func(p Param) bool { return p.Name == name })
		switch {
		case n < 0 && (quote != 0 || i > 0 && t[i-1] == '$'):
			continue // something like awk '{print}' or ${HOME}
		case n < 0:
			return nil, userError(fmt.Sprintf("{%s} is in the command but not in the parameter list.", name))
		case quote != 0:
			return nil, userError(fmt.Sprintf("Please remove the quotes around {%s}. Values are quoted for you.", name))
		case i > 0 && t[i-1] == '$':
			return nil, userError(fmt.Sprintf("Please write {%s} without the $.", name))
		}
		used[name] = true
		pieces = append(pieces, piece{text: t[start:i]}, piece{param: &c.Params[n]})
		i += len(name) + 1
		start = i + 1
	}
	if quote != 0 {
		return nil, userError("The command has a quote that is never closed.")
	}
	if m := evaluates.FindStringSubmatch(t); m != nil {
		risky = m[2]
	}
	if risky != "" && len(used) > 0 {
		return nil, userError("A command with parameters can't use " + risky + ", because values can't be protected there.")
	}
	for _, p := range c.Params {
		if !used[p.Name] {
			return nil, userError(fmt.Sprintf("The parameter %s is not used. Add {%s} to the command or remove it.", p.Name, p.Name))
		}
	}
	return append(pieces, piece{text: t[start:]}), nil
}

// render builds the command line, checking every value.
func (c *Command) render(values func(name string) string) (string, error) {
	return c.assemble(func(p *Param) (string, error) { return p.check(values(p.Name)) })
}

// preview shows the command line with example values.
func (c *Command) preview() (string, error) {
	return c.assemble(func(p *Param) (string, error) {
		switch p.Type {
		case "fixed":
			return p.Value, nil
		case "choice":
			return p.Choices[0], nil
		case "number":
			return strconv.FormatInt(p.Min, 10), nil
		}
		return "<" + p.Label + ">", nil
	})
}

func (c *Command) assemble(value func(*Param) (string, error)) (string, error) {
	pieces, err := c.parse()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	for _, p := range pieces {
		if p.param == nil {
			b.WriteString(p.text)
			continue
		}
		v, err := value(p.param)
		if err != nil {
			return "", err
		}
		b.WriteString(shellQuote(v))
	}
	return b.String(), nil
}

// check validates a value entered by a user. Fixed parameters ignore what was sent.
func (p *Param) check(v string) (string, error) {
	switch p.Type {
	case "fixed":
		return p.Value, nil
	case "choice":
		if !slices.Contains(p.Choices, v) {
			return "", userError(fmt.Sprintf("%s: please pick one of the choices.", p.Label))
		}
		return v, nil
	case "number":
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < p.Min || n > p.Max {
			return "", userError(fmt.Sprintf("%s: please enter a whole number from %d to %d.", p.Label, p.Min, p.Max))
		}
		return strconv.FormatInt(n, 10), nil
	case "text":
		re, err := regexp.Compile(`\A(?:` + p.Pattern + `)\z`)
		if err != nil {
			return "", err
		}
		switch {
		case v == "":
			return "", userError(fmt.Sprintf("%s: please fill this in.", p.Label))
		case len(v) > maxValue || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) || !re.MatchString(v):
			return "", userError(strings.TrimSpace(fmt.Sprintf("%s: this value isn't allowed. %s", p.Label, p.Hint)))
		case strings.HasPrefix(v, "-") && !p.AllowDash:
			return "", userError(fmt.Sprintf("%s: this can't start with a dash.", p.Label))
		}
		return v, nil
	}
	return "", fmt.Errorf("parameter %q has unknown type %q", p.Name, p.Type)
}

// validate checks everything an admin entered.
func (c *Command) validate() error {
	var err error
	if c.Name, err = validName(c.Name); err != nil {
		return err
	}
	if len(c.Description) > 1000 {
		return userError("Please keep the description under 1000 characters.")
	}
	if !sshUser.MatchString(c.SSHUser) {
		return userError("Please enter a valid SSH user, such as root.")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 3600 {
		return userError("The time limit must be from 1 to 3600 seconds.")
	}
	seen := map[string]bool{}
	for i := range c.Params {
		p := &c.Params[i]
		bad := func(msg string) error {
			return userError(fmt.Sprintf("Parameter %d (%s): %s", i+1, p.Name, msg))
		}
		if !paramName.MatchString(p.Name) {
			return bad("the name must start with a letter and use only a-z, 0-9 and _.")
		}
		if seen[p.Name] {
			return bad("this name is used twice.")
		}
		seen[p.Name] = true
		if p.Label == "" {
			p.Label = p.Name
		}
		plain := func(s string) bool {
			return len(s) <= maxValue && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
		}
		if !plain(p.Label) || !plain(p.Hint) {
			return bad("the label or help text is too long or has unusual characters.")
		}
		switch p.Type {
		case "fixed":
			if !plain(p.Value) {
				return bad("the value is too long or has unusual characters.")
			}
		case "choice":
			if len(p.Choices) == 0 || slices.ContainsFunc(p.Choices, func(s string) bool { return !plain(s) }) {
				return bad("please enter at least one choice, one per line.")
			}
		case "number":
			if p.Min > p.Max {
				return bad("the lowest number is above the highest.")
			}
		case "text":
			if p.Pattern == "" {
				return bad("please enter a pattern the text must match.")
			}
			// Compiled alone first, so that a stray ")" can't escape the group that anchors it.
			if _, err := regexp.Compile(p.Pattern); err != nil {
				return bad("the pattern is not a valid regular expression.")
			}
			if _, err := regexp.Compile(`\A(?:` + p.Pattern + `)\z`); err != nil {
				return bad("the pattern is not a valid regular expression.")
			}
		default:
			return bad("please choose a type.")
		}
	}
	_, err = c.parse()
	return err
}
