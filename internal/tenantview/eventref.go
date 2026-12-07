// SPDX-License-Identifier: BUSL-1.1

package tenantview

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// Event references (C0543, M0067). A tenant reads the bytes of its own events
// verbatim through audit search and export, so a new event must not carry a raw
// outbox row ID or agent job ID: both count every tenant's activity.
//
// An event reference is written into the same integer field the raw ID used
// to occupy. Raw IDs are far below 2^52, so a reader tells the two shapes apart
// by magnitude: a value of 2^52 or more is a reference, anything smaller is a
// raw ID from an event written before the change. References stay below 2^53,
// so they are exact in a JSON number read as a double.
const (
	// RefBase is the smallest event reference.
	RefBase int64 = 1 << crypto.PermuteBits
	// refLimit is the first value that is neither a raw ID nor a reference.
	refLimit int64 = 1 << (crypto.PermuteBits + 1)
)

// EncodeRef returns the value a new event carries for raw row ID id. A
// non-positive ID is returned as it is so a caller's own validation still
// sees it. An ID that cannot be scrambled (no key, or an ID at or above 2^52)
// is returned as zero, never as itself: the raw counter must not reach an
// event, and zero names no row, so every reader refuses the event.
func EncodeRef(tenantID, kind string, id int64) int64 {
	if id <= 0 {
		return id
	}
	if id >= RefBase {
		return 0
	}
	p, ok := crypto.Permute52(key(), tweak(tenantID, kind), uint64(id), false) // #nosec G115 -- id is in (0, 2^52) (CWE-190)
	if !ok {
		return 0
	}
	return RefBase + int64(p) // #nosec G115 -- p is below 2^52 (CWE-190)
}

// DecodeRef returns the raw row ID an event field names, whichever shape the
// event was written in. ok is false for a value that is neither a raw ID nor
// a reference this deployment made for the tenant (zero, negative, or at or
// above 2^53).
func DecodeRef(tenantID, kind string, v int64) (int64, bool) {
	switch {
	case v <= 0 || v >= refLimit:
		return 0, false
	case v < RefBase:
		return v, true
	}
	n, ok := crypto.Permute52(key(), tweak(tenantID, kind), uint64(v-RefBase), true) // #nosec G115 -- v-RefBase is in [0, 2^52) (CWE-190)
	if !ok || n == 0 {
		return 0, false
	}
	return int64(n), true // #nosec G115 -- n is below 2^52 (CWE-190)
}

// IsRef reports whether v is in the reference shape.
func IsRef(v int64) bool { return v >= RefBase && v < refLimit }

// SameEventRefs reports whether two payloads of one event are equal when the
// named integer fields of both are compared as the raw IDs they stand for. It
// is how a writer recognizes a retained event as the one it was about to
// append, whichever shape (raw from an older replica, reference from this one)
// each side was written in. A field of a nested object is named with dots ("a.b"). Fields not named are
// compared byte for byte.
func SameEventRefs(tenantID, kind string, a, b []byte, fields ...string) bool {
	if bytes.Equal(a, b) {
		return true
	}
	na, oka := normalizeRefs(tenantID, kind, a, fields)
	nb, okb := normalizeRefs(tenantID, kind, b, fields)
	return oka && okb && bytes.Equal(na, nb)
}

func normalizeRefs(tenantID, kind string, data []byte, fields []string) ([]byte, bool) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, false
	}
	for _, field := range fields {
		normalizeField(tenantID, kind, obj, strings.Split(field, "."))
	}
	return encodeSorted(obj), true
}

// normalizeField rewrites the integer at path (names joined by "." in the
// caller's field) to the raw ID it stands for. A path that is absent or does
// not end in an integer is left as it is.
func normalizeField(tenantID, kind string, obj map[string]json.RawMessage, path []string) {
	raw, present := obj[path[0]]
	if !present {
		return
	}
	if len(path) > 1 {
		var inner map[string]json.RawMessage
		if err := json.Unmarshal(raw, &inner); err != nil || inner == nil {
			return
		}
		normalizeField(tenantID, kind, inner, path[1:])
		obj[path[0]] = encodeSorted(inner)
		return
	}
	var v int64
	if err := json.Unmarshal(raw, &v); err != nil {
		return
	}
	if id, ok := DecodeRef(tenantID, kind, v); ok {
		obj[path[0]] = json.RawMessage(formatInt(id))
	}
}

func encodeSorted(obj map[string]json.RawMessage) []byte {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out bytes.Buffer
	out.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			out.WriteByte(',')
		}
		name, _ := json.Marshal(k)
		out.Write(name)
		out.WriteByte(':')
		out.Write(obj[k])
	}
	out.WriteByte('}')
	return out.Bytes()
}

func formatInt(v int64) []byte {
	b, _ := json.Marshal(v)
	return b
}
