// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// encoding/json accepts a repeated field and may silently replace a whole
// provider list. Inspect the original keys while the defaulted configuration
// is still private. Only run after typed decoding has checked the shapes.
func checkConfigFields(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	return checkConfigValue(d, reflect.TypeFor[Config](), "config")
}

// Skip the encoded scalar, including any byte-backed credential, without
// asking Decoder.Token to make a Go string of its contents.
type skipConfigValue struct{}

func (*skipConfigValue) UnmarshalJSON([]byte) error { return nil }

func checkConfigValue(d *json.Decoder, typ reflect.Type, path string) error {
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == nil || !configContainer(typ) {
		return d.Decode(&skipConfigValue{})
	}
	opening, err := d.Token()
	if err != nil || opening == nil {
		return err
	} // null
	switch opening {
	case json.Delim('['):
		for i := 0; d.More(); i++ {
			if err := checkConfigValue(d, typ.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		if err := checkConfigObject(d, typ, path); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unexpected configuration shape at %s", path)
	}
	_, err = d.Token()
	return err
}

func configContainer(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct, reflect.Map:
		return true
	case reflect.Array, reflect.Slice:
		// Scalar lists cannot hide duplicate keys. A []byte value may be
		// encoded as a base64 string.
		return t.Elem().Kind() == reflect.Pointer || configContainer(t.Elem())
	default:
		return false
	}
}

func checkConfigObject(d *json.Decoder, typ reflect.Type, path string) error {
	seen := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return fmt.Errorf("invalid setting name at %s", path)
		}
		var fieldType reflect.Type
		child := path
		if typ.Kind() == reflect.Map {
			// Operator-defined role and resource names are case-sensitive. Keep
			// them out of errors, even when the same name was given twice.
			fieldType = typ.Elem()
		} else if name, t := configField(typ, key); t != nil {
			key, fieldType, child = name, t, path+"."+name
		}
		if seen[key] {
			return fmt.Errorf("duplicate setting in %s at byte %d. Keep one entry per setting and combine list items into one array", child, d.InputOffset())
		}
		seen[key] = true
		if err := checkConfigValue(d, fieldType, child); err != nil {
			return err
		}
	}
	return nil
}

// Match the JSON tags of the control-plane settings, including the case
// aliases accepted by encoding/json. Unknown fields retain their usual
// forward-compatible handling.
func configField(t reflect.Type, key string) (string, reflect.Type) {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		if strings.EqualFold(name, key) {
			return name, f.Type
		}
	}
	return "", nil
}
