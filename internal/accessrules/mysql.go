// SPDX-License-Identifier: BUSL-1.1
package accessrules

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

var mysqlClassifierNames = append(slices.Clone(mysqlOperationNames), "PREPARE", "EXECUTE", "DEALLOCATE", "LOAD")

// MySQLOperations inspects both ordinary-string escape modes and executable
// version comments. It keeps only public operation classes, never quoted values.
// Stored programs and dynamically constructed SQL remain lexical bypasses.
func MySQLOperations(raw []byte) ([]string, error) {
	if len(raw) > MaxStatementBytes || !utf8.Valid(raw) || mysqlHasUnsupportedControl(raw) {
		return nil, ErrUninspectable
	}
	// One reading per server lexing mode: backslash escapes on or off
	// (NO_BACKSLASH_ESCAPES) crossed with ANSI_QUOTES, where a double quote opens
	// an identifier that takes no backslash escape. A statement is read as every
	// mode would read it, so a payload that only one mode can lex still shows the
	// operations that mode executes.
	var seen [64]bool
	lexed := false
	for _, mode := range mysqlLexModes {
		var s [64]bool
		if mysqlOperations(raw, mode.backslash, mode.ansi, 0, &s) != nil {
			continue
		}
		lexed = true
		for i := range s {
			seen[i] = seen[i] || s[i]
		}
	}
	if !lexed {
		return nil, ErrUninspectable
	}
	out := []string{}
	for i, name := range mysqlClassifierNames {
		if seen[i] {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out, nil
}

// mysqlLexModes are the server lexing modes a MySQL-wire statement is read
// under. The gateway cannot see the target's sql_mode, so it reads all four.
var mysqlLexModes = [...]struct{ backslash, ansi bool }{
	{false, false}, {true, false}, {false, true}, {true, true},
}

// mysqlExecutableComment returns the offset past the executable-comment marker
// ("!" for MySQL, "M!" for MariaDB) that opens a comment body, and whether the
// body is executable. Digits that follow are a version gate, skipped.
func mysqlExecutableComment(raw []byte, start, end int) (int, bool) {
	switch {
	case start < end && raw[start] == '!':
		start++
	case start+1 < end && raw[start] == 'M' && raw[start+1] == '!':
		start += 2
	default:
		return start, false
	}
	for start < end && raw[start] >= '0' && raw[start] <= '9' {
		start++
	}
	return start, true
}

// mysqlHasUnsupportedControl keeps operation and risk classification on the
// same accepted byte vocabulary. Ordinary SQL separators remain available.
func mysqlHasUnsupportedControl(raw []byte) bool {
	for _, c := range raw {
		if c == 127 || c < 32 && c != '\t' && c != '\n' && c != '\r' {
			return true
		}
	}
	return false
}

func mysqlOperations(raw []byte, backslash, ansi bool, depth int, seen *[64]bool) error {
	if depth > 8 {
		return ErrUninspectable
	}
	for i := 0; i < len(raw); {
		switch {
		case raw[i] == '#' || raw[i] == '-' && i+2 < len(raw) && raw[i+1] == '-' && raw[i+2] <= 32:
			for i < len(raw) && raw[i] != '\n' {
				i++
			}
		case raw[i] == '/' && i+1 < len(raw) && raw[i+1] == '*':
			start := i + 2
			end := bytes.Index(raw[start:], []byte("*/"))
			if end < 0 {
				return ErrUninspectable
			}
			end += start
			if body, ok := mysqlExecutableComment(raw, start, end); ok {
				if err := mysqlOperations(raw[body:end], backslash, ansi, depth+1, seen); err != nil {
					return err
				}
			}
			i = end + 2
		case raw[i] == '\'' || raw[i] == '"' || raw[i] == '`':
			quote := raw[i]
			i++
			closed := false
			for i < len(raw) {
				if raw[i] == quote {
					i++
					if i < len(raw) && raw[i] == quote {
						i++
						continue
					}
					closed = true
					break
				}
				if backslash && quote != '`' && !(ansi && quote == '"') && raw[i] == '\\' {
					i++
					if i >= len(raw) {
						return ErrUninspectable
					}
				}
				i++
			}
			if !closed {
				return ErrUninspectable
			}
		case pgWordStart(raw[i]):
			start := i
			i++
			for i < len(raw) && pgWord(raw[i]) {
				i++
			}
			if i-start <= 32 {
				var word [32]byte
				for n, c := range raw[start:i] {
					if c >= 'a' && c <= 'z' {
						c -= 'a' - 'A'
					}
					word[n] = c
				}
				for n, name := range mysqlClassifierNames {
					if bytes.Equal(word[:i-start], []byte(name)) {
						seen[n] = true
						break
					}
				}
			}
		default:
			i++
		}
	}
	return nil
}

func UnsupportedMySQLControl(ops []string) bool {
	for _, op := range ops {
		if op == "PREPARE" || op == "EXECUTE" || op == "DEALLOCATE" || op == "LOAD" || op == "SET" {
			return true
		}
	}
	return false
}
