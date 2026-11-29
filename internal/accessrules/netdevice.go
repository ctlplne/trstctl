// SPDX-License-Identifier: BUSL-1.1
package accessrules

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

// netDeviceOperationNames are the network device commands a rule can name
// (A270): verbs that change, save, restart or leave a device's command line.
var netDeviceOperationNames = []string{"bash", "clear", "commit", "configure", "copy", "create", "deactivate", "debug", "delete", "diagnose", "edit", "erase",
	"execute", "format", "guestshell", "insert", "load", "modify", "no", "python", "python3", "reload", "rename", "request", "restart", "rollback", "run", "save", "set", "shutdown", "start", "tclsh", "write"}

// These device verbs and output filters have no persistent device effect.
// An unknown verb remains uninspectable while command rules are active.
var netDeviceReadOnlyNames = []string{"count", "display", "exclude", "get", "include", "match", "ping", "show", "traceroute"}

// NetDeviceOperations reads each command line and each pipe segment. It
// follows navigation prefixes to the actual verb, and treats unknown verbs as
// uninspectable so active command rules receive a decision. An abbreviation
// of two or more letters names every operation it could mean.
func NetDeviceOperations(raw []byte) ([]string, error) {
	if len(raw) > MaxSSHCommandBytes || !utf8.Valid(raw) {
		return nil, ErrUninspectable
	}
	for _, c := range raw {
		if (c < 0x20 && c != '\r' && c != '\n') || c == 0x7f {
			return nil, ErrUninspectable
		}
		if c == ';' || c == '&' || c == '`' {
			return nil, ErrUninspectable
		}
	}
	out := []string{}
	for _, line := range bytes.FieldsFunc(raw, func(r rune) bool { return r == '\r' || r == '\n' }) {
		for _, segment := range bytes.Split(line, []byte{'|'}) {
			words := bytes.Fields(bytes.ToLower(segment))
			for len(words) > 0 {
				switch string(words[0]) {
				case "do", "top", "exit":
					if len(words) > 1 {
						words = words[1:]
						continue
					}
				case "up":
					if len(words) > 1 {
						words = words[1:]
						if len(words) > 1 && decimalWord(words[0]) {
							words = words[1:]
						}
						continue
					}
				}
				break
			}
			if len(words) == 0 {
				return nil, ErrUninspectable
			}
			word := words[0]
			known := false
			for _, name := range netDeviceOperationNames {
				if bytes.Equal(word, []byte(name)) || len(word) >= 2 && bytes.HasPrefix([]byte(name), word) {
					known = true
					if !slices.Contains(out, name) {
						out = append(out, name)
					}
				}
			}
			for _, name := range netDeviceReadOnlyNames {
				if bytes.Equal(word, []byte(name)) || len(word) >= 2 && bytes.HasPrefix([]byte(name), word) {
					known = true
				}
			}
			if !known {
				return nil, ErrUninspectable
			}
		}
	}
	slices.Sort(out)
	return out, nil
}

func decimalWord(word []byte) bool {
	if len(word) == 0 {
		return false
	}
	for _, b := range word {
		if b < '0' || b > '9' {
			return false
		}
	}
	return true
}
