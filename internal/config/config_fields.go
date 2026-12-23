// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"reflect"
	"strings"
)

// encoding/json accepts a repeated field and may silently replace a whole
// provider list. Inspect the original keys while the defaulted configuration
// is still private. Only run after typed decoding has checked the shapes.
func checkConfigFields(data []byte, fromYAML bool) ([]UnknownSetting, error) {
	c := configFieldCheck{Decoder: json.NewDecoder(bytes.NewReader(data)), fromYAML: fromYAML}
	err := c.value(reflect.TypeFor[Config](), "")
	return c.unknown, err
}

// UnknownSetting is a name in the settings file that no setting has, and the one that was
// probably meant. It has no effect. It does not stop the start, because the file may be written
// for a newer release than the one that a rollback brought back.
type UnknownSetting struct {
	Name  string
	Meant string
}

// UnknownFileSettings reads them from the settings file itself, for a configuration that was
// refused: a misspelled name is often the reason.
func UnknownFileSettings(getenv func(string) string) []UnknownSetting {
	data, err := os.ReadFile(getenv("TRSTCTL_CONFIG_FILE")) // #nosec G304 -- the operator's own config file (CWE-22)
	if err != nil {
		return nil
	}
	data, fromYAML, err := settingsJSON(data)
	if err != nil {
		return nil
	}
	unknown, _ := checkConfigFields(data, fromYAML)
	return unknown
}

type configFieldCheck struct {
	*json.Decoder
	fromYAML bool
	unknown  []UnknownSetting
}

// at names a setting by its path in the file.
func at(path, name string) string { return strings.TrimPrefix(path+"."+name, ".") }

// place names the part of the file that an error is about.
func place(path string) string {
	if path == "" {
		return "config"
	}
	return "config." + path
}

// Skip the encoded scalar, including any byte-backed credential, without
// asking Decoder.Token to make a Go string of its contents.
type skipConfigValue struct{ given bool }

func (v *skipConfigValue) UnmarshalJSON(raw []byte) error {
	v.given = string(raw) != "null" && string(raw) != `""`
	return nil
}

func (d *configFieldCheck) value(typ reflect.Type, path string) error {
	for typ != nil && typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	if typ == nil || !configContainer(typ) {
		var scalar skipConfigValue
		if err := d.Decode(&scalar); err != nil {
			return err
		}
		if d.fromYAML && scalar.given && typ != nil && typ.Kind() == reflect.Slice && typ.Elem().Kind() == reflect.Uint8 {
			// Settings of this kind are credentials, and reading YAML makes text of them that
			// cannot be wiped from memory.
			return fmt.Errorf("%s: a YAML settings file cannot hold a credential itself. Name the file or the stored secret that holds it, or use a JSON file", place(path))
		}
		return nil
	}
	opening, err := d.Token()
	if err != nil || opening == nil {
		return err
	} // null
	switch opening {
	case json.Delim('['):
		for i := 0; d.More(); i++ {
			if err := d.value(typ.Elem(), fmt.Sprintf("%s[%d]", path, i)); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		if err := d.object(typ, path); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unexpected configuration shape at %s", place(path))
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

func (d *configFieldCheck) object(typ reflect.Type, path string) error {
	seen := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return fmt.Errorf("invalid setting name at %s", place(path))
		}
		var fieldType reflect.Type
		child := path
		if typ.Kind() == reflect.Map {
			// Operator-defined role and resource names are case-sensitive. Keep
			// them out of errors, even when the same name was given twice.
			fieldType = typ.Elem()
		} else if name, t := configField(typ, key); t != nil {
			key, fieldType, child = name, t, at(path, name)
		} else if !strings.HasPrefix(key, "_") && !strings.HasPrefix(key, "$") && !strings.HasPrefix(key, "//") {
			// Those are the ways to write a comment or to name a schema in JSON.
			d.unknown = append(d.unknown, UnknownSetting{Name: at(path, key), Meant: closestField(typ, path, key)})
		}
		if seen[key] {
			return fmt.Errorf("duplicate setting in %s at byte %d. Keep one entry per setting and combine list items into one array", place(child), d.InputOffset())
		}
		seen[key] = true
		if err := d.value(fieldType, child); err != nil {
			return err
		}
	}
	return nil
}

// Match the JSON tags of the control-plane settings, including the case
// aliases accepted by encoding/json.
func configField(t reflect.Type, key string) (string, reflect.Type) {
	for name, f := range configFields(t) {
		if strings.EqualFold(name, key) {
			return name, f
		}
	}
	return "", nil
}

// configFields yields the settings of a part of the file by their names there.
func configFields(t reflect.Type) iter.Seq2[string, reflect.Type] {
	return func(yield func(string, reflect.Type) bool) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
				for name, inner := range configFields(f.Type) {
					if !yield(name, inner) {
						return
					}
				}
				continue
			}
			if name == "" {
				name = f.Name
			}
			if !yield(name, f.Type) {
				return
			}
		}
	}
}

// closestField returns the setting of the same part of the file that a few changed letters
// turn this name into, if there is one.
func closestField(t reflect.Type, path, key string) string {
	best, bestCost := "", max(1, min(len(key)/5, 3))+1
	for name := range configFields(t) {
		if cost := editDistance(strings.ToLower(key), name); cost < bestCost {
			best, bestCost = at(path, name), cost
		}
	}
	return best
}
