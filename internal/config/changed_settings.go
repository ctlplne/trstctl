// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"net/url"
	"reflect"
	"slices"
	"strings"
)

// Setting is one value in effect that differs from the default.
type Setting struct{ Name, Value string }

// secretWords mark a setting whose value is never printed: only that it is set.
var secretWords = []string{"password", "passwd", "secret", "token", "key", "credential", "dsn", "webhook", "header", "passphrase", "salt", "pin"}

// ChangedSettings lists the values in effect that differ from the defaults, in the
// order of the settings' names, so that a value that looks right and is wrong can
// be read back. Secrets and file paths read "set", and a list of records only says
// how many it holds: their fields name credentials and where to find them. Socket
// paths are left to the summary, which names the ones in use.
func ChangedSettings(c *Config) []Setting {
	var out []Setting
	changedValues("", reflect.ValueOf(*c), reflect.ValueOf(*Default()), &out)
	slices.SortFunc(out, func(a, b Setting) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func changedValues(name string, value, standard reflect.Value, out *[]Setting) {
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return
		}
		value = value.Elem()
		if standard.IsValid() && !standard.IsNil() {
			standard = standard.Elem()
		} else {
			standard = reflect.Zero(value.Type())
		}
	}
	switch {
	case value.Kind() == reflect.Struct:
		changedFields(name, value, standard, out)
	case value.Kind() == reflect.Map || value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Struct:
		if value.Len() > 0 && !reflect.DeepEqual(value.Interface(), standard.Interface()) {
			*out = append(*out, Setting{Name: name, Value: fmt.Sprintf("%d entries", value.Len())})
		}
	default:
		if value.IsZero() && standard.IsZero() || reflect.DeepEqual(value.Interface(), standard.Interface()) {
			return
		}
		if strings.Contains(name[strings.LastIndex(name, ".")+1:], "socket") {
			return
		}
		*out = append(*out, Setting{Name: name, Value: shownValue(name, value)})
	}
}

func changedFields(name string, value, standard reflect.Value, out *[]Setting) {
	for i := range value.NumField() {
		field := value.Type().Field(i)
		tag, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if !field.IsExported() || tag == "-" {
			continue
		}
		child := name
		switch {
		case tag != "":
			child = strings.TrimPrefix(name+"."+tag, ".")
		case !field.Anonymous:
			child = strings.TrimPrefix(name+"."+strings.ToLower(field.Name), ".")
		}
		changedValues(child, value.Field(i), standard.Field(i), out)
	}
}

// shownValue is how a changed value is printed.
func shownValue(name string, value reflect.Value) string {
	switch value.Kind() {
	case reflect.Bool, reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		return fmt.Sprint(value.Interface())
	}
	// Bytes are how this package holds secret material.
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.Uint8 {
		return "set"
	}
	last := strings.ToLower(name[strings.LastIndex(name, ".")+1:])
	if slices.ContainsFunc([]string{"_file", "_path", "_dir", "_ref"}, func(s string) bool { return strings.HasSuffix(last, s) }) ||
		slices.ContainsFunc(secretWords, func(word string) bool { return namesWord(last, word) }) {
		return "set"
	}
	if value.Kind() == reflect.String {
		return shownText(value.String())
	}
	if value.Kind() == reflect.Slice && value.Type().Elem().Kind() == reflect.String {
		parts := make([]string, value.Len())
		for i := range parts {
			parts[i] = shownText(value.Index(i).String())
		}
		return strings.Join(parts, ",")
	}
	return "set"
}

// namesWord matches a secret word as a part of a setting name: "pin" is in
// "user_pin" and not in "shipping".
func namesWord(name, word string) bool {
	if len(word) > 3 {
		return strings.Contains(name, word)
	}
	return slices.Contains(strings.Split(name, "_"), word)
}

// shownText keeps only the scheme and host of an address: a user name, a path or a
// query of it can carry a credential.
func shownText(text string) string {
	if strings.HasPrefix(text, "/") || strings.HasPrefix(text, "file:") {
		return "set"
	}
	if !strings.Contains(text, "://") {
		if text == "" {
			return `""`
		}
		return text
	}
	u, err := url.Parse(text)
	if err != nil || u.Host == "" {
		return "set"
	}
	shown := u.Scheme + "://" + u.Host
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil {
		shown += " (more not shown)"
	}
	return shown
}
