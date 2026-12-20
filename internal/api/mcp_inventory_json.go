// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// The JSON decoder normally keeps the last count or members array when
// a key repeats. Reject ambiguous evidence and ambiguous requests alike.
func mcpUniqueObjectKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	// Accept nested selectors such as waves -> members -> identity.
	// Keep recursion bounded even for unknown fields in future responses.
	var value func(int) bool
	value = func(depth int) bool {
		if depth > 8 {
			return false
		}
		tok, err := d.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				k, ok := key.(string)
				// Field names are ASCII. Require that before folding case.
				if strings.IndexFunc(k, func(r rune) bool { return r > 127 }) >= 0 {
					return false
				}
				k = strings.ToLower(k)
				if e != nil || !ok || seen[k] {
					return false
				}
				seen[k] = true
				if !value(depth + 1) {
					return false
				}
			}
		case json.Delim('['):
			for d.More() {
				if !value(depth + 1) {
					return false
				}
			}
		default:
			return true
		}
		_, err = d.Token()
		return err == nil
	}
	if !value(0) {
		return false
	}
	_, err := d.Token()
	return errors.Is(err, io.EOF)
}
