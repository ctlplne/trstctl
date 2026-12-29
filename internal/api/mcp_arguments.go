// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// A call names its path values and query values by name. They travel as text
// in the route, so a model's number or true/false is taken as the text it
// stands for, and any other type is refused with the argument's name and what
// it takes.

// mcpQueryArguments holds the query values of a call.
type mcpQueryArguments map[string]string

// mcpPathArguments holds the path values of a call.
type mcpPathArguments map[string]string

func (m *mcpQueryArguments) UnmarshalJSON(raw []byte) error {
	return unmarshalMCPArguments("query", raw, true, (*map[string]string)(m))
}

func (m *mcpPathArguments) UnmarshalJSON(raw []byte) error {
	return unmarshalMCPArguments("path_params", raw, false, (*map[string]string)(m))
}

func unmarshalMCPArguments(label string, raw []byte, allowBool bool, out *map[string]string) error {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return errors.New(label + " must be an object of named values")
	}
	values := make(map[string]string, len(members))
	for name, member := range members {
		member = bytes.TrimSpace(member)
		switch {
		case len(member) == 0 || member[0] == 'n':
			// A null value stands for an argument that is not given.
		case member[0] == '"':
			var text string
			if err := json.Unmarshal(member, &text); err != nil {
				return errors.New(label + "." + name + " must be text")
			}
			values[name] = text
		case (member[0] == '-' || (member[0] >= '0' && member[0] <= '9')) && json.Valid(member):
			values[name] = string(member)
		case allowBool && (string(member) == "true" || string(member) == "false"):
			values[name] = string(member)
		default:
			return errors.New(label + "." + name + " must be " + mcpArgumentTypes(allowBool))
		}
	}
	*out = values
	return nil
}

func mcpArgumentTypes(allowBool bool) string {
	if allowBool {
		return "text, a number or true or false"
	}
	return "text or a number"
}

// mcpTypeMismatch is the text of the decoder's refusal of a value of the wrong
// type for a field of the call.
var mcpTypeMismatch = regexp.MustCompile(`json: cannot unmarshal (\w+(?: \w+)?) into Go struct field mcpCallRequest\.(\S+) of type (\S+)`)

// decodeMCPCall reads a call's arguments. A wrong type is answered with the
// argument's name and what it takes, not with the name of a Go type.
func decodeMCPCall(r *http.Request, req *mcpCallRequest) error {
	err := decodeJSON(r, req)
	var refusal *apiError
	if !errors.As(err, &refusal) {
		return err
	}
	text := strings.TrimPrefix(refusal.detail, "invalid JSON body: ")
	if match := mcpTypeMismatch.FindStringSubmatch(text); match != nil {
		return errStatus(http.StatusBadRequest, match[2]+" must be "+mcpGoTypeWords(match[3])+", not "+mcpJSONKindWords(match[1]))
	}
	if strings.HasPrefix(text, "query") || strings.HasPrefix(text, "path_params") {
		return errStatus(refusal.status, text)
	}
	return err
}

func mcpGoTypeWords(goType string) string {
	switch {
	case goType == "string":
		return "text"
	case strings.HasPrefix(goType, "int"), strings.HasPrefix(goType, "uint"):
		return "a whole number"
	case goType == "bool":
		return "true or false"
	case strings.HasPrefix(goType, "map"):
		return "an object"
	}
	return "a different type"
}

func mcpJSONKindWords(kind string) string {
	switch kind {
	case "number":
		return "a number"
	case "object":
		return "an object"
	case "array":
		return "a list"
	case "bool":
		return "true or false"
	case "string":
		return "text"
	}
	return kind
}
