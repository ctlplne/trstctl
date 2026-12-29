// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	googleuuid "github.com/google/uuid"
)

// mcpCheckDepth bounds how far a request is read against its schema, so a
// deeply nested body cannot cost more than the schema itself does.
const mcpCheckDepth = 8

// mcpRequestChecker reads a request against the OpenAPI schema its route
// declares. It refuses only what the contract rules out: a missing required
// member, a value of the wrong type, a value outside a fixed list, one that
// breaks a stated format, pattern or limit. Anything the contract leaves open
// passes, so the route's own handler stays the final judge.
type mcpRequestChecker struct {
	components map[string]*Schema
	patterns   map[string]*regexp.Regexp
}

func newMCPRequestChecker(components map[string]*Schema) *mcpRequestChecker {
	return &mcpRequestChecker{components: components, patterns: map[string]*regexp.Regexp{}}
}

// checkBody reads a JSON request body against the named component schema.
func (c *mcpRequestChecker) checkBody(schemaName string, optional bool, body []byte) error {
	if len(bytes.TrimSpace(body)) == 0 {
		if optional || !c.hasRequired(schemaName) {
			return nil
		}
		return errStatus(http.StatusBadRequest, "the request body is required: send the arguments in body")
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return errStatus(http.StatusBadRequest, "body must be one JSON object")
	}
	return c.check(&Schema{Ref: "#/components/schemas/" + schemaName}, value, "body", 0)
}

func (c *mcpRequestChecker) hasRequired(schemaName string) bool {
	schema := c.components[schemaName]
	return schema != nil && len(schema.Required) > 0
}

func (c *mcpRequestChecker) resolve(s *Schema) *Schema {
	for range mcpCheckDepth {
		if s == nil || s.Ref == "" {
			return s
		}
		s = c.components[mcpRefName(s.Ref)]
	}
	return nil
}

func (c *mcpRequestChecker) check(s *Schema, value any, path string, depth int) error {
	s = c.resolve(s)
	if s == nil || value == nil || depth > mcpCheckDepth {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		return c.checkObject(s, v, path, depth)
	case []any:
		return c.checkArray(s, v, path, depth)
	case string:
		return c.checkText(s, v, path)
	case json.Number:
		return c.checkNumber(s, v, path)
	case bool:
		if s.Type != "" && s.Type != "boolean" {
			return mcpWrongType(path, s.Type)
		}
	}
	return nil
}

func (c *mcpRequestChecker) checkObject(s *Schema, v map[string]any, path string, depth int) error {
	if s.Type != "" && s.Type != "object" {
		return mcpWrongType(path, s.Type)
	}
	for _, name := range s.Required {
		if got, present := v[name]; !present || got == nil {
			return errStatus(http.StatusBadRequest, path+"."+name+" is required")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(v)) {
		switch {
		case s.Properties[name] != nil:
			if err := c.check(s.Properties[name], v[name], path+"."+name, depth+1); err != nil {
				return err
			}
		case s.AdditionalProperties != nil:
			if err := c.check(s.AdditionalProperties, v[name], path+"."+name, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *mcpRequestChecker) checkArray(s *Schema, v []any, path string, depth int) error {
	if s.Type != "" && s.Type != "array" {
		return mcpWrongType(path, s.Type)
	}
	if s.MinItems > 0 && len(v) < s.MinItems {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("%s needs at least %d items", path, s.MinItems))
	}
	if s.MaxItems > 0 && len(v) > s.MaxItems {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("%s takes at most %d items", path, s.MaxItems))
	}
	for i, item := range v {
		if err := c.check(s.Items, item, path+"["+strconv.Itoa(i)+"]", depth+1); err != nil {
			return err
		}
	}
	return nil
}

func (c *mcpRequestChecker) checkNumber(s *Schema, v json.Number, path string) error {
	switch s.Type {
	case "", "number":
	case "integer":
		n, err := v.Int64()
		if err != nil {
			return errStatus(http.StatusBadRequest, path+" must be a whole number")
		}
		if s.Maximum != 0 && n > s.Maximum {
			return errStatus(http.StatusBadRequest, fmt.Sprintf("%s must be at most %d", path, s.Maximum))
		}
	default:
		return mcpWrongType(path, s.Type)
	}
	return nil
}

func (c *mcpRequestChecker) checkText(s *Schema, v, path string) error {
	if s.Type != "" && s.Type != "string" {
		return mcpWrongType(path, s.Type)
	}
	if v == "" {
		// An empty text stands for "not given" in most handlers; the route
		// itself decides whether that is acceptable.
		return nil
	}
	if len(s.Enum) > 0 && !slices.Contains(s.Enum, v) {
		return errStatus(http.StatusBadRequest, path+" must be one of "+strings.Join(s.Enum, ", "))
	}
	if n := utf8.RuneCountInString(v); (s.MinLength > 0 && n < s.MinLength) || (s.MaxLength > 0 && n > s.MaxLength) {
		return errStatus(http.StatusBadRequest, path+" must be "+mcpLengthWords(s)+" characters")
	}
	if s.Pattern != "" && !c.matches(s.Pattern, v) {
		return errStatus(http.StatusBadRequest, path+" must match the pattern "+s.Pattern)
	}
	return checkTextFormat(s.Format, v, path)
}

func checkTextFormat(format, v, path string) error {
	switch format {
	case "uuid":
		if _, err := googleuuid.Parse(v); err != nil {
			return errStatus(http.StatusBadRequest, path+" must be a UUID")
		}
	case "date-time":
		if _, err := time.Parse(time.RFC3339Nano, v); err != nil {
			return errStatus(http.StatusBadRequest, path+" must be a time in RFC 3339 form, such as 2027-01-31T09:30:00Z")
		}
	case "date":
		if _, err := time.Parse(time.DateOnly, v); err != nil {
			return errStatus(http.StatusBadRequest, path+" must be a date such as 2027-01-31")
		}
	case "uri":
		if u, err := url.Parse(v); err != nil || u.Scheme == "" {
			return errStatus(http.StatusBadRequest, path+" must be an absolute URL")
		}
	}
	return nil
}

func (c *mcpRequestChecker) matches(pattern, v string) bool {
	re, ok := c.patterns[pattern]
	if !ok {
		re, _ = regexp.Compile(pattern)
		c.patterns[pattern] = re
	}
	// A pattern that Go cannot read is the contract's problem, not the caller's.
	return re == nil || re.MatchString(v)
}

func mcpLengthWords(s *Schema) string {
	switch {
	case s.MinLength > 0 && s.MaxLength > 0:
		return fmt.Sprintf("%d to %d", s.MinLength, s.MaxLength)
	case s.MaxLength > 0:
		return fmt.Sprintf("at most %d", s.MaxLength)
	default:
		return fmt.Sprintf("at least %d", s.MinLength)
	}
}

// mcpTypeWords names an OpenAPI type the way a person says it.
func mcpTypeWords(openapiType string) string {
	switch openapiType {
	case "string":
		return "text"
	case "integer":
		return "a whole number"
	case "number":
		return "a number"
	case "boolean":
		return "true or false"
	case "array":
		return "a list"
	case "object":
		return "an object"
	}
	return openapiType
}

func mcpWrongType(path, openapiType string) error {
	return errStatus(http.StatusBadRequest, path+" must be "+mcpTypeWords(openapiType))
}

// checkParams reads the query arguments of a call against the route's own
// list: a required one that is missing and a value of the wrong form.
func (c *mcpRequestChecker) checkParams(params []param, values url.Values, label string) error {
	for _, p := range params {
		text := strings.TrimSpace(values.Get(p.name))
		if text == "" {
			if p.required {
				return errStatus(http.StatusBadRequest, label+"."+p.name+" is required")
			}
			continue
		}
		var err error
		switch p.typ {
		case "integer":
			if _, convErr := strconv.ParseInt(text, 10, 64); convErr != nil {
				err = mcpWrongType(label+"."+p.name, "integer")
			}
		case "boolean":
			if text != "true" && text != "false" {
				err = mcpWrongType(label+"."+p.name, "boolean")
			}
		case "string", "":
			err = checkTextFormat(p.format, text, label+"."+p.name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
