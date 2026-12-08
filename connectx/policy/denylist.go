// Package policy provides ConnectX command line deny-list matching (best-effort).
// No command names are hardcoded for matching — rules come from config / Admin UI.
package policy

import (
	_ "embed"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

// ProfileStrict means: defaults file rules + any extras.
const ProfileStrict = "strict"

// ProfileOff disables deny-list filtering.
const ProfileOff = "off"

// ProfileCustom uses only the operator-managed deny_extra list.
// Empty custom list → no rules (operators must add via UI) unless they Reset to defaults.
const ProfileCustom = "custom"

//go:embed defaults.json
var defaultsJSON []byte

var (
	defaultsOnce sync.Once
	defaultsList []string
)

// DefaultRules returns the packaged default deny list (from defaults.json), 
// optionally overridden by CLOFIX_DENY_DEFAULTS_FILE.
func DefaultRules() []string {
	defaultsOnce.Do(func() {
		defaultsList = loadDefaults()
	})
	out := make([]string, len(defaultsList))
	copy(out, defaultsList)
	return out
}

func loadDefaults() []string {
	if p := strings.TrimSpace(os.Getenv("CLOFIX_DENY_DEFAULTS_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			var list []string
			if json.Unmarshal(b, &list) == nil && len(list) > 0 {
				return cleanRules(list)
			}
		}
	}
	var list []string
	if err := json.Unmarshal(defaultsJSON, &list); err != nil {
		return nil
	}
	return cleanRules(list)
}

func cleanRules(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" || seen[raw] {
			continue
		}
		seen[raw] = true
		out = append(out, raw)
	}
	return out
}

// Engine matches complete shell lines against configured rules only.
type Engine struct {
	patterns     []*regexp.Regexp
	patternRules []string // parallel to patterns, original rule text for messages
	commands     []string
	enabled      bool
}

// New builds an engine from operator-supplied rules only.
// defaults.json is never auto-injected — it is only a UI suggestion via DefaultRules().
func New(profile string, extra []string) *Engine {
	profile = strings.ToLower(strings.TrimSpace(profile))
	e := &Engine{}
	if profile == ProfileOff {
		return e
	}
	for _, raw := range cleanRules(extra) {
		e.addRule(raw)
	}
	return e
}

func (e *Engine) addRule(raw string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	display := raw
	forceRegex := false
	if strings.HasPrefix(strings.ToLower(raw), "re:") {
		raw = strings.TrimSpace(raw[3:])
		display = raw
		forceRegex = true
	}
	if forceRegex || looksLikeRegex(raw) {
		re, err := regexp.Compile("(?i)" + raw)
		if err != nil {
			re = regexp.MustCompile("(?i)" + regexp.QuoteMeta(raw))
		}
		e.patterns = append(e.patterns, re)
		e.patternRules = append(e.patternRules, display)
		e.enabled = true
		return
	}
	cmd := strings.Fields(raw)
	if len(cmd) == 0 {
		return
	}
	quoted := make([]string, len(cmd))
	for i, p := range cmd {
		quoted[i] = regexp.QuoteMeta(p)
	}
	body := strings.Join(quoted, `\s+`)
	re := regexp.MustCompile(`(?i)^\s*(sudo\s+)?` + body + `(\s|$)`)
	e.patterns = append(e.patterns, re)
	e.patternRules = append(e.patternRules, display)
	e.enabled = true
	if len(cmd) == 1 {
		e.commands = append(e.commands, strings.ToLower(cmd[0]))
	}
}

func looksLikeRegex(s string) bool {
	// Explicit regex: leading backslash (e.g. \bpasswd\b) or re: prefix.
	if strings.HasPrefix(s, `\`) || strings.HasPrefix(strings.ToLower(s), "re:") {
		return true
	}
	// Shell globs in plain deny rules (rm -rf /*) must NOT become unanchored regex —
	// that caused surprising false denials. Only treat as regex when meta appears
	// outside a trailing path-glob token.
	fields := strings.Fields(s)
	for _, f := range fields {
		if strings.HasSuffix(f, "*") && !strings.ContainsAny(strings.TrimSuffix(f, "*"), "[](){}|^$+?\\") {
			// trailing glob only → plain command rule (literal *)
			continue
		}
		for _, r := range f {
			switch r {
			case '[', ']', '(', ')', '{', '}', '|', '^', '$', '*', '+', '?', '\\':
				return true
			}
		}
	}
	return false
}

// Enabled reports whether any rules are active.
func (e *Engine) Enabled() bool {
	return e != nil && e.enabled && (len(e.patterns) > 0 || len(e.commands) > 0)
}

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[a-zA-Z]|\x1b].*?\x07|\x1b[()][AB012]`)

// NormalizeLine strips CSI/control noise so typed commands still match.
func NormalizeLine(line string) string {
	line = ansiRE.ReplaceAllString(line, "")
	line = strings.Map(func(r rune) rune {
		if r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, line)
	return strings.TrimSpace(line)
}

func firstToken(line string) string {
	fields := strings.Fields(NormalizeLine(line))
	if len(fields) == 0 {
		return ""
	}
	tok := strings.ToLower(fields[0])
	if tok == "sudo" && len(fields) > 1 {
		return strings.ToLower(fields[1])
	}
	return tok
}

// Denied returns true if the completed line matches a deny rule.
func (e *Engine) Denied(line string) bool {
	return e.DenyReason(line) != ""
}

// DenyReason returns a short rule hint when denied, or "" if allowed.
func (e *Engine) DenyReason(line string) string {
	if !e.Enabled() {
		return ""
	}
	line = NormalizeLine(line)
	if line == "" {
		return ""
	}
	tok := firstToken(line)
	for _, cmd := range e.commands {
		if tok == cmd || strings.HasPrefix(tok, cmd+".") {
			return cmd
		}
	}
	for i, re := range e.patterns {
		if re.MatchString(line) {
			if i < len(e.patternRules) && e.patternRules[i] != "" {
				return e.patternRules[i]
			}
			return "pattern"
		}
	}
	return ""
}

// DeniedAfterCompletion handles Tab-expanded command names (e.g. "pass" → "passwd").
// Only applies to a single command token (no args) so Tab during `apt update` args
// cannot false-match unrelated denials like curl/dd.
func (e *Engine) DeniedAfterCompletion(typed string) bool {
	return e.DenyReasonAfterCompletion(typed) != ""
}

// DenyReasonAfterCompletion is DenyReason plus single-token Tab prefix matching.
func (e *Engine) DenyReasonAfterCompletion(typed string) string {
	if reason := e.DenyReason(typed); reason != "" {
		return reason
	}
	if !e.Enabled() {
		return ""
	}
	fields := strings.Fields(NormalizeLine(typed))
	if len(fields) != 1 {
		return ""
	}
	tok := firstToken(typed)
	if tok == "" || len(tok) < 3 {
		return ""
	}
	for _, cmd := range e.commands {
		if strings.HasPrefix(cmd, tok) {
			return cmd
		}
	}
	return ""
}

// NormalizeAccessMinutes returns 15, 30, or 60 (default 30). Legacy JIT helper.
func NormalizeAccessMinutes(m int) int {
	switch m {
	case 15, 30, 60:
		return m
	default:
		return 30
	}
}

// NormalizeIdleMinutes returns 5, 10, 15, or 30 (default 15).
func NormalizeIdleMinutes(m int) int {
	switch m {
	case 5, 10, 15, 30:
		return m
	default:
		return 15
	}
}
