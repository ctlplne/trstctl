// SPDX-License-Identifier: LicenseRef-trstctl-EE

package scim

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

type PatchOp struct {
	Schemas    []string         `json:"schemas"`
	Operations []PatchOperation `json:"Operations"`
}

type PatchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path,omitempty"`
	Value json.RawMessage `json:"value,omitempty"`
}

// userSchemaPrefix is the core User schema URN a path may carry before the
// attribute name.
const userSchemaPrefix = "urn:ietf:params:scim:schemas:core:2.0:user:"

// patchPath is the attribute path, lower-cased, without a core schema URN.
func patchPath(path string) string {
	p := strings.ToLower(strings.TrimSpace(path))
	return strings.TrimPrefix(p, userSchemaPrefix)
}

// jsonKey finds an object member by name without regard to letter case.
func jsonKey(m map[string]json.RawMessage, name string) (json.RawMessage, bool) {
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return nil, false
}

// ApplyUserPatch applies the operations it understands and refuses the rest:
// an operation other than add, replace or remove, or a value it cannot read,
// is an error, so a deactivation sent in a form this server does not handle is
// never acknowledged as applied (C0215).
func ApplyUserPatch(u *User, ops []PatchOperation) error {
	for _, op := range ops {
		action := strings.ToLower(strings.TrimSpace(op.Op))
		if action == "remove" {
			switch patchPath(op.Path) {
			case "username":
				u.UserName = ""
			case "externalid":
				u.ExternalID = ""
			}
			continue
		}
		if action != "replace" && action != "add" {
			return fmt.Errorf("scim: unsupported patch operation %q", op.Op)
		}
		switch patchPath(op.Path) {
		case "active":
			b, err := parseSCIMBool(op.Value)
			if err != nil {
				return err
			}
			u.Active = Flag(b)
		case "username":
			u.UserName = jsonString(op.Value)
		case "externalid":
			u.ExternalID = jsonString(op.Value)
		case "displayname":
			u.DisplayName = jsonString(op.Value)
		case "name.formatted":
			if u.Name == nil {
				u.Name = &Name{}
			}
			u.Name.Formatted = jsonString(op.Value)
		case "":
			var m map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &m); err != nil {
				return fmt.Errorf("scim: patch value is not an object: %w", err)
			}
			if v, ok := jsonKey(m, "active"); ok {
				b, err := parseSCIMBool(v)
				if err != nil {
					return err
				}
				u.Active = Flag(b)
			}
			if v, ok := jsonKey(m, "externalId"); ok {
				u.ExternalID = trimJSONString(v)
			}
			if v, ok := jsonKey(m, "userName"); ok {
				u.UserName = trimJSONString(v)
			}
			if v, ok := jsonKey(m, "displayName"); ok {
				u.DisplayName = trimJSONString(v)
			}
		}
	}
	return nil
}

type GroupPatch struct {
	Add         []string
	Remove      []string
	ReplaceAll  *[]string
	DisplayName *string
}

var memberFilterRe = regexp.MustCompile(`(?i)value\s+eq\s+"([^"]+)"`)

// ParseGroupPatch reads the operations it understands and ignores the rest.
// Callers that must not acknowledge a patch they did not apply use
// ParseGroupPatchStrict.
func ParseGroupPatch(ops []PatchOperation) GroupPatch {
	gp, _ := parseGroupPatch(ops)
	return gp
}

// ParseGroupPatchStrict is ParseGroupPatch that refuses what it would drop: an
// operation other than add, replace or remove; a members removal that names no
// member; and a replacement value that is not JSON (C0215).
func ParseGroupPatchStrict(ops []PatchOperation) (GroupPatch, error) {
	return parseGroupPatch(ops)
}

func parseGroupPatch(ops []PatchOperation) (GroupPatch, error) {
	var gp GroupPatch
	var firstErr error
	fail := func(format string, args ...any) {
		if firstErr == nil {
			firstErr = fmt.Errorf(format, args...)
		}
	}
	for _, op := range ops {
		action := strings.ToLower(strings.TrimSpace(op.Op))
		path := strings.TrimSpace(op.Path)
		lpath := strings.ToLower(path)
		if action != "add" && action != "replace" && action != "remove" {
			fail("scim: unsupported patch operation %q", op.Op)
			continue
		}
		switch {
		case action == "remove" && strings.HasPrefix(lpath, "members"):
			if all := memberFilterRe.FindAllStringSubmatch(path, -1); len(all) > 0 {
				for _, m := range all {
					gp.Remove = append(gp.Remove, m[1])
				}
			} else if members := parseMembers(op.Value); len(members) > 0 {
				gp.Remove = append(gp.Remove, members...)
			} else {
				fail("scim: a members removal must name the members to remove")
			}
		case action == "add" && lpath == "members":
			gp.Add = append(gp.Add, parseMembers(op.Value)...)
		case action == "replace" && lpath == "members":
			ms := parseMembers(op.Value)
			gp.ReplaceAll = &ms
		case (action == "replace" || action == "add") && lpath == "displayname":
			v := jsonString(op.Value)
			gp.DisplayName = &v
		case action == "replace" && lpath == "":
			var m map[string]json.RawMessage
			if err := json.Unmarshal(op.Value, &m); err != nil {
				fail("scim: group patch value is not an object: %v", err)
				continue
			}
			if v, ok := jsonKey(m, "displayName"); ok {
				s := trimJSONString(v)
				gp.DisplayName = &s
			}
			if v, ok := jsonKey(m, "members"); ok {
				ms := parseMembers(v)
				gp.ReplaceAll = &ms
			}
		}
	}
	return gp, firstErr
}

func parseMembers(raw json.RawMessage) []string {
	var arr []Member
	if err := json.Unmarshal(raw, &arr); err == nil {
		out := make([]string, 0, len(arr))
		for _, m := range arr {
			if m.Value != "" {
				out = append(out, m.Value)
			}
		}
		return out
	}
	var one Member
	if err := json.Unmarshal(raw, &one); err == nil && one.Value != "" {
		return []string{one.Value}
	}
	return nil
}

func parseSCIMBool(raw json.RawMessage) (bool, error) {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(string(raw)), `"`))
	switch s {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("scim: invalid boolean value %q", string(raw))
}

func jsonString(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return trimJSONString(raw)
}

func trimJSONString(raw json.RawMessage) string {
	return strings.Trim(strings.TrimSpace(string(raw)), `"`)
}
