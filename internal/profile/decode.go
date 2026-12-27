// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"trstctl.com/trstctl/internal/inputtext"
)

// Decode reads a rule that somebody is writing. It accepts one spelling of each field: an
// unknown field, a field in other letter case and a repeated field are refused. The second
// result is what to store, so that every later reader reads what was checked here.
func Decode(spec json.RawMessage) (CertificateProfile, json.RawMessage, error) {
	var p CertificateProfile
	if err := inputtext.OneSpelling(spec); err != nil {
		return p, nil, fmt.Errorf("profile: %w", err)
	}
	var sent any
	dec := json.NewDecoder(bytes.NewReader(spec))
	dec.UseNumber()
	if err := dec.Decode(&sent); err != nil {
		return p, nil, fmt.Errorf("profile: decode certificate profile: %w", err)
	}
	if err := exactFields(sent, reflect.TypeFor[CertificateProfile](), ""); err != nil {
		return p, nil, fmt.Errorf("profile: %w", err)
	}
	if err := json.Unmarshal(spec, &p); err != nil {
		return p, nil, fmt.Errorf("profile: decode certificate profile: %w", err)
	}
	if fields, ok := sent.(map[string]any); ok {
		if mode, ok := fields["acme_auth_mode"].(string); ok {
			p.ACMEAuthMode = ACMEAuthMode(strings.TrimSpace(mode))
			fields["acme_auth_mode"] = string(p.ACMEAuthMode)
		}
	}
	stored, err := json.Marshal(sent)
	if err != nil {
		return p, nil, fmt.Errorf("profile: encode certificate profile: %w", err)
	}
	return p, stored, nil
}

// exactFields refuses an object key that is not the exact JSON name of a field of t.
func exactFields(value any, t reflect.Type, path string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if reflect.PointerTo(t).Implements(reflect.TypeFor[json.Unmarshaler]()) {
		return nil
	}
	switch v := value.(type) {
	case []any:
		if t.Kind() != reflect.Slice {
			return nil
		}
		for _, item := range v {
			if err := exactFields(item, t.Elem(), path); err != nil {
				return err
			}
		}
	case map[string]any:
		for key, item := range v {
			var next reflect.Type
			switch t.Kind() {
			case reflect.Map:
				next = t.Elem()
			case reflect.Struct:
				field, ok := jsonField(t, key)
				if !ok {
					return fmt.Errorf("unknown field %q. Check its spelling; capital letters count", path+key)
				}
				next = field
			default:
				return nil
			}
			if err := exactFields(item, next, path+key+"."); err != nil {
				return err
			}
		}
	}
	return nil
}

func jsonField(t reflect.Type, name string) (reflect.Type, bool) {
	for _, field := range reflect.VisibleFields(t) {
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if field.IsExported() && tag == name {
			return field.Type, true
		}
	}
	return nil, false
}
