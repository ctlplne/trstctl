// SPDX-License-Identifier: BUSL-1.1

package inputtext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// ErrSecondSpelling means an object names one field twice, exactly or in other letter case.
var ErrSecondSpelling = errors.New("a field stands twice in one object")

// FoldKey is the one form of an object key under which encoding/json matches it to a field:
// letter case does not count.
func FoldKey(key string) string {
	return strings.Map(func(r rune) rune {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return unicode.ToLower(next)
			}
			r = next
		}
	}, key)
}

// OneSpelling refuses a document in which any object has two keys that differ at most in
// letter case. A check that decodes such a document reads the last of them; PostgreSQL
// sorts the keys of a stored copy, so a later reader can get the other one.
func OneSpelling(raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var objects []map[string]bool // nil for an array
	wantKey := false
	for {
		token, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if wantKey {
			if key, ok := token.(string); ok {
				seen := objects[len(objects)-1]
				if seen[FoldKey(key)] {
					return fmt.Errorf("%w: %q. Send each field once", ErrSecondSpelling, key)
				}
				seen[FoldKey(key)] = true
				wantKey = false
				continue
			}
		}
		switch token {
		case json.Delim('{'):
			objects = append(objects, map[string]bool{})
		case json.Delim('['):
			objects = append(objects, nil)
		case json.Delim('}'), json.Delim(']'):
			objects = objects[:len(objects)-1]
		}
		wantKey = len(objects) > 0 && objects[len(objects)-1] != nil
	}
}
