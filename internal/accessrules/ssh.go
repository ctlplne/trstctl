// SPDX-License-Identifier: BUSL-1.1
package accessrules

import (
	"bytes"
	"slices"
	"strings"
	"unicode/utf8"
)

const MaxSSHCommandBytes = 64 << 10

// SSHOperations recognizes direct command positions, not shell containment.
// Only configured public program classes leave this lexer. Arguments, expansions
// and quoted nested programs never become policy input or source evidence.
func SSHOperations(raw []byte) ([]string, error) {
	if len(raw) > MaxSSHCommandBytes || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return nil, ErrUninspectable
	}
	out := []string{}
	command, redirect := true, false
	// wrap names the wrapper (sudo, nice, timeout, ...) whose own options are
	// being skipped to reach the program it runs (M0020).
	wrap, skipValue, durationPending := "", false, false
	for i := 0; i < len(raw); {
		c := raw[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if next, target, ok, err := sshRedirection(raw, i); ok {
			if err != nil {
				return nil, err
			}
			redirect = target
			i = next
			continue
		}
		if c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == '{' {
			command = true
			redirect = false
			wrap, skipValue = "", false
			i++
			continue
		}
		if c == ')' || c == '}' {
			command = c == ')'
			wrap, skipValue = "", false
			i++
			continue
		}
		if c == '#' {
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
			continue
		}
		if c >= '0' && c <= '9' && command {
			n := i
			for n < len(raw) && raw[n] >= '0' && raw[n] <= '9' {
				n++
			}
			if n < len(raw) && (raw[n] == '<' || raw[n] == '>') {
				i = n
				if next, target, ok, err := sshRedirection(raw, i); ok {
					if err != nil {
						return nil, err
					}
					redirect = target
					i = next
					continue
				}
			}
		}
		capture := command && !redirect
		word, next, dynamic, quoted, glob, err := sshCommandWord(raw, i, capture)
		if err != nil {
			return nil, err
		}
		i = next
		if redirect {
			redirect = false
			clear(word)
			continue
		}
		if !command {
			clear(word)
			continue
		}
		if sshAssignment(word) {
			clear(word)
			continue
		}
		if !quoted && (bytes.Equal(word, []byte("if")) || bytes.Equal(word, []byte("then")) || bytes.Equal(word, []byte("else")) || bytes.Equal(word, []byte("elif")) || bytes.Equal(word, []byte("while")) || bytes.Equal(word, []byte("until")) || bytes.Equal(word, []byte("do")) || bytes.Equal(word, []byte("!"))) {
			clear(word)
			continue
		}
		if wrap != "" {
			w := string(word)
			switch {
			case skipValue:
				skipValue = false
				clear(word)
				continue
			case len(w) > 1 && w[0] == '-':
				if wrap == "env" && (w == "--split-string" || strings.HasPrefix(w, "--split-string=") || sshEnvSplitOption(w)) {
					// env -S runs a program named inside one quoted string.
					clear(word)
					return nil, ErrUninspectable
				}
				if sshWrapperOptionTakesValue(wrap, w) {
					skipValue = true
				}
				if wrap == "command" && sshCommandLookupOption(w) {
					wrap, command = "", false
				}
				clear(word)
				continue
			case wrap == "timeout" && durationPending:
				durationPending = false
				clear(word)
				continue
			}
			wrap, skipValue, durationPending = "", false, false
		}
		// C0423-class bypass (M0020): an unquoted glob in command position can
		// name any program, so it cannot be matched by name.
		if glob && string(word) != "[" && string(word) != "[[" {
			clear(word)
			return nil, ErrUninspectable
		}
		if dynamic {
			clear(word)
			return nil, ErrUninspectable
		}
		command = false
		base := word
		if n := bytes.LastIndexByte(base, '/'); n >= 0 {
			base = base[n+1:]
		}
		for _, name := range sshOperationNames {
			if bytes.Equal(base, []byte(name)) && !slices.Contains(out, name) {
				out = append(out, name)
				break
			}
		}
		if sshWrappers[string(base)] {
			// The wrapper runs the next program: keep reading in command
			// position so that program is examined too.
			wrap, command, skipValue = string(base), true, false
			durationPending = wrap == "timeout"
		}
		clear(word)
	}
	slices.Sort(out)
	return out, nil
}

// sshRedirection returns the first byte after a shell redirection operator.
// A descriptor target is part of the operator; a path target is the next word.
func sshRedirection(raw []byte, start int) (int, bool, bool, error) {
	i := start
	if raw[i] == '&' && i+1 < len(raw) && raw[i+1] == '>' {
		i++
	} else if raw[i] != '<' && raw[i] != '>' {
		return 0, false, false, nil
	}
	c := raw[i]
	if c == '<' && i+1 < len(raw) && raw[i+1] == '<' {
		return 0, false, true, ErrUninspectable
	}
	i++
	if i < len(raw) && (raw[i] == c || c == '>' && raw[i] == '|') {
		i++
	} else if i < len(raw) && raw[i] == '&' {
		i++
		if i < len(raw) && raw[i] == '-' {
			return i + 1, false, true, nil
		}
		startDescriptor := i
		for i < len(raw) && raw[i] >= '0' && raw[i] <= '9' {
			i++
		}
		if i > startDescriptor {
			return i, false, true, nil
		}
		if i == len(raw) {
			return 0, false, true, ErrUninspectable
		}
	}
	return i, true, true, nil
}

func sshCommandWord(raw []byte, start int, capture bool) ([]byte, int, bool, bool, bool, error) {
	word := []byte{}
	dynamic, quoted, glob := false, false, false
	overflow := false
	add := func(c byte) {
		if capture && len(word) < 4096 {
			word = append(word, c)
		} else if capture {
			overflow = true
		}
	}
	i := start
	for i < len(raw) {
		c := raw[i]
		if c == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			dynamic = true
			add(c)
			i++
			depth := 0
			for i < len(raw) {
				c = raw[i]
				if c == '\'' || c == '"' || c == '`' {
					clear(word)
					return nil, 0, false, false, false, ErrUninspectable
				}
				if c == '\\' && i+1 < len(raw) {
					add(c)
					i++
					add(raw[i])
					i++
					continue
				}
				switch c {
				case '{':
					depth++
				case '}':
					depth--
				}
				add(c)
				i++
				if depth == 0 {
					break
				}
			}
			if depth != 0 {
				clear(word)
				return nil, 0, false, false, false, ErrUninspectable
			}
			continue
		}
		if bytes.IndexByte([]byte(" \t\r\n;|&(){}<>"), c) >= 0 {
			break
		}
		if c == '\\' {
			if i+1 >= len(raw) {
				clear(word)
				return nil, 0, false, false, false, ErrUninspectable
			}
			i++
			if raw[i] != '\n' {
				add(raw[i])
			}
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quoted = true
			quote := c
			i++
			closed := false
			for i < len(raw) {
				c = raw[i]
				if c == quote {
					i++
					closed = true
					break
				}
				if quote == '"' && (c == '$' || c == '`') {
					dynamic = true
				}
				if quote == '"' && c == '\\' {
					if i+1 >= len(raw) {
						break
					}
					i++
					c = raw[i]
				}
				add(c)
				i++
			}
			if !closed {
				clear(word)
				return nil, 0, false, false, false, ErrUninspectable
			}
			continue
		}
		if c == '$' || c == '`' {
			dynamic = true
		}
		if c == '*' || c == '?' || c == '[' {
			glob = true
		}
		add(c)
		i++
	}
	if i == start {
		clear(word)
		return nil, 0, false, false, false, ErrUninspectable
	}
	if overflow {
		clear(word)
		return nil, 0, false, false, false, ErrUninspectable
	}
	return word, i, dynamic, quoted, glob, nil
}
func sshAssignment(word []byte) bool {
	n := bytes.IndexByte(word, '=')
	if n < 1 {
		return false
	}
	for i, c := range word[:n] {
		valid := c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9'
		if !valid {
			return false
		}
	}
	return true
}

// sshWrappers run the program named after them (and their own options).
var sshWrappers = map[string]bool{"sudo": true, "doas": true, "env": true, "nohup": true, "nice": true, "ionice": true, "time": true,
	"timeout": true, "command": true, "exec": true, "builtin": true, "xargs": true, "stdbuf": true}

// sshWrapperShortValues are, per wrapper, the short options that take a value.
var sshWrapperShortValues = map[string]string{
	"sudo": "CDghprRtTuU", "doas": "uC", "env": "uCS", "nice": "n", "ionice": "cnpPt", "timeout": "sk",
	"xargs": "adEIiLlnPs", "stdbuf": "ioe", "time": "fo", "exec": "a",
}

// sshWrapperLongValues are the long options that take a separate value.
var sshWrapperLongValues = map[string][]string{
	"sudo":    {"--user", "--group", "--host", "--prompt", "--close-from", "--role", "--type", "--command-timeout", "--chdir", "--chroot", "--other-user"},
	"env":     {"--unset", "--chdir"},
	"nice":    {"--adjustment"},
	"ionice":  {"--class", "--classdata", "--pid", "--pgid"},
	"timeout": {"--signal", "--kill-after"},
	"xargs":   {"--arg-file", "--delimiter", "--eof", "--max-args", "--max-lines", "--max-procs", "--max-chars", "--replace"},
	"stdbuf":  {"--input", "--output", "--error"},
	"time":    {"--format", "--output"},
}

// sshWrapperOptionTakesValue reports whether option consumes the following
// word as its value. A value attached to the option itself (-uroot,
// --user=root) consumes nothing more.
func sshWrapperOptionTakesValue(wrap, option string) bool {
	if strings.HasPrefix(option, "--") {
		if strings.Contains(option, "=") {
			return false
		}
		return slices.Contains(sshWrapperLongValues[wrap], option)
	}
	letters := sshWrapperShortValues[wrap]
	for i := 1; i < len(option); i++ {
		if strings.IndexByte(letters, option[i]) >= 0 {
			return i == len(option)-1
		}
	}
	return false
}

// sshEnvSplitOption reports whether a short env option cluster contains -S.
func sshEnvSplitOption(option string) bool {
	return !strings.HasPrefix(option, "--") && strings.Contains(option[1:], "S")
}

// sshCommandLookupOption reports command -v / -V, which describe a program
// instead of running it.
func sshCommandLookupOption(option string) bool {
	return !strings.HasPrefix(option, "--") && strings.ContainsAny(option[1:], "vV")
}
