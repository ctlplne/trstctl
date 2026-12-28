// SPDX-License-Identifier: BUSL-1.1

// Package jsonkeys finds a field that stands twice in a JSON document. Two readers of such a
// document can see two different values, so nothing that is judged, approved or signed may
// hold one.
package jsonkeys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
// sorts the keys of a stored copy, so a later reader can get the other one. encoding/json
// also adds the second of two such fields to what the first one filled, so a reader of the
// decoded document does not see what an operation makes of it.
//
// Below a member named in freeKeys the names are the sender's own, such as the names of
// secrets. There two keys in different letter case are two entries, and only the same key
// twice is refused.
//
// It reads keys only: no value of the document is copied.
func OneSpelling(raw []byte, freeKeys ...string) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if key, twice := secondKey(raw, false, freeKeys); twice {
		return sendOnce(key)
	}
	if !json.Valid(raw) {
		return errors.New("the document is not valid JSON")
	}
	return nil
}

// OneKey refuses only a key that stands twice in the same letters. It is for a document of
// another program whose names are its own, such as the labels of a cluster object.
func OneKey(raw []byte) error {
	if key, twice := secondKey(raw, true, nil); twice {
		return sendOnce(key)
	}
	return nil
}

func sendOnce(key string) error {
	return fmt.Errorf("%w: %q. Send each field once", ErrSecondSpelling, key)
}

// SavedFile refuses a saved answer in which a field stands twice, by the rules of OneSpelling.
// Whoever opens such a file reads the first of the two, and a check of its signature the last,
// so "verified" would be said of a file that begins with something else.
func SavedFile(raw []byte, freeKeys ...string) error {
	if key, twice := secondKey(raw, false, freeKeys); twice {
		return fmt.Errorf("%w: %q. The file was changed", ErrSecondSpelling, key)
	}
	return nil
}

// openValue is one object or array that the scan is inside.
type openValue struct {
	seen          map[string]bool // nil for an array
	wantKey, free bool
	key           string // the member that is being read
}

// secondKey walks the objects and arrays of raw and names the first key that stands twice. It
// does not judge the syntax: what is not JSON is refused by whoever decodes it.
func secondKey(raw []byte, exact bool, freeKeys []string) (string, bool) {
	var open []openValue
	for i := 0; i < len(raw); i++ {
		var top *openValue
		if len(open) > 0 {
			top = &open[len(open)-1]
		}
		switch raw[i] {
		case '"':
			end := stringEnd(raw, i)
			if end < 0 {
				return "", false
			}
			if top != nil && top.seen != nil && top.wantKey {
				key, ok := keyText(raw[i : end+1])
				if !ok {
					return "", false
				}
				folded := key
				if !exact && !top.free {
					folded = FoldKey(key)
				}
				if top.seen[folded] {
					return key, true
				}
				top.seen[folded], top.key, top.wantKey = true, key, false
			}
			i = end
		case '{', '[':
			next := openValue{}
			if top != nil {
				next.free = top.free || slices.ContainsFunc(freeKeys, func(name string) bool { return strings.EqualFold(name, top.key) })
				next.key = top.key
				if top.seen != nil {
					next.key = ""
				}
			}
			if raw[i] == '{' {
				next.seen, next.wantKey = map[string]bool{}, true
			}
			open = append(open, next)
		case '}', ']':
			if top == nil {
				return "", false
			}
			open = open[:len(open)-1]
		case ',':
			if top != nil && top.seen != nil {
				top.wantKey = true
			}
		}
	}
	return "", false
}

// stringEnd is the index of the quote that closes the string opened at start, or -1.
func stringEnd(raw []byte, start int) int {
	for i := start + 1; i < len(raw); i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

// keyText is the text of a quoted key as encoding/json reads it.
func keyText(quoted []byte) (string, bool) {
	if bytes.IndexByte(quoted, '\\') < 0 {
		return strings.ToValidUTF8(string(quoted[1:len(quoted)-1]), "�"), true
	}
	var key string
	if json.Unmarshal(quoted, &key) != nil {
		return "", false
	}
	return key, true
}
