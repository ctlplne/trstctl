// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"encoding/json"
	"fmt"
	"maps"
)

// Some records carry text that only a named circle of people may read. The audit
// view and its exports say that such a record happened, who made it and when,
// and keep the named fields out. An event type registers its fields from an init
// before the first read; a type that a release already wrote is never added,
// because its records would no longer match what was exported before.
// The holds on recordings are Core's and say which case one belongs to.
var withheldFields = map[string][]string{
	"pam.session.recording_hold_added":   {"case_id"},
	"pam.session.recording_hold_removed": {"case_id"},
}

const withheldWord = "withheld"

// RegisterWithheldFields keeps the named top-level fields of one event type out
// of audit views, searches and exports.
func RegisterWithheldFields(eventType string, fields ...string) {
	withheldFields[eventType] = append(withheldFields[eventType], fields...)
}

// WithheldFields returns a copy of what is kept out, by event type.
func WithheldFields() map[string][]string { return maps.Clone(withheldFields) }

func withoutWithheldFields(eventType string, data []byte) ([]byte, error) {
	fields := withheldFields[eventType]
	if len(fields) == 0 || len(data) == 0 {
		return data, nil
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, fmt.Errorf("audit: invalid event payload")
	}
	for _, name := range fields {
		if _, ok := object[name]; ok {
			object[name] = json.RawMessage(`"` + withheldWord + `"`)
		}
	}
	return json.Marshal(object)
}
