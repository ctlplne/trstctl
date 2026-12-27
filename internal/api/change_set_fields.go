// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"slices"
	"strings"
)

// ChangeField is one field that applying an object would change.
type ChangeField struct {
	Field   string `json:"field"`
	Current string `json:"current"`
	Planned string `json:"planned"`
}

// maxChangeFieldValue bounds one shown value; a long one is cut, and says so.
const maxChangeFieldValue = 500

// changedFields compares the entry that would put the object back, which is the
// object as it reads now, with the same object's entry in the change set. An
// object whose current state holds a secret has no such entry, so no value of
// it is ever shown.
func changedFields(planned ChangeSet, current ChangeSet) []ChangeField {
	now, want := changeEntries(current), changeEntries(planned)
	var out []ChangeField
	for section, entries := range now {
		for _, have := range entries {
			for _, entry := range want[section] {
				if !sameChangeEntry(have, entry) {
					continue
				}
				flatHave, flatWant := flattenFields("", have), flattenFields("", entry)
				names := map[string]bool{}
				for name := range flatHave {
					names[name] = true
				}
				for name := range flatWant {
					names[name] = true
				}
				for name := range names {
					if flatHave[name] != flatWant[name] {
						out = append(out, ChangeField{Field: name, Current: boundedValue(flatHave[name]), Planned: boundedValue(flatWant[name])})
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b ChangeField) int { return strings.Compare(a.Field, b.Field) })
	return out
}

// changeEntries reads a change set as its sections of entries.
func changeEntries(cs ChangeSet) map[string][]map[string]any {
	out := map[string][]map[string]any{}
	raw, err := json.Marshal(cs)
	if err != nil {
		return out
	}
	var sections map[string]any
	if json.Unmarshal(raw, &sections) != nil {
		return out
	}
	for name, value := range sections {
		switch v := value.(type) {
		case map[string]any:
			out[name] = []map[string]any{v}
		case []any:
			for _, item := range v {
				if entry, ok := item.(map[string]any); ok {
					out[name] = append(out[name], entry)
				}
			}
		}
	}
	return out
}

// sameChangeEntry reports whether two entries name the same object.
func sameChangeEntry(a, b map[string]any) bool {
	for _, id := range []string{"key", "subject", "agent_id", "name"} {
		left, ok := a[id].(string)
		right, also := b[id].(string)
		if ok && also {
			return strings.TrimSpace(left) == strings.TrimSpace(right)
		}
	}
	return true // a section with one object, such as the policy
}

// flattenFields gives each leaf value its path. A value that is absent, empty
// or an empty list reads the same.
func flattenFields(prefix string, value map[string]any) map[string]string {
	out := map[string]string{}
	for name, v := range value {
		path := prefix + name
		switch x := v.(type) {
		case map[string]any:
			for inner, s := range flattenFields(path+".", x) {
				out[inner] = s
			}
		case string:
			if s := strings.TrimSpace(x); s != "" {
				out[path] = s
			}
		case nil:
		case []any:
			if len(x) > 0 {
				raw, _ := json.Marshal(x)
				out[path] = string(raw)
			}
		default:
			raw, _ := json.Marshal(x)
			out[path] = string(raw)
		}
	}
	return out
}

func boundedValue(s string) string {
	if len(s) <= maxChangeFieldValue {
		return s
	}
	return strings.ToValidUTF8(s[:maxChangeFieldValue], "") + "… (cut)"
}
