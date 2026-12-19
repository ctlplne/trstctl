// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// PrepareSource adds one provider to a private copy. Only the two named paths
// can change. Never marshal the effective Config: that would persist defaults
// and environment overrides and could discard unrelated or future fields.
// The caller owns and wipes both byte slices.
func PrepareSource(base []byte, provider DynamicSecretProviderConfig, enable bool, getenv func(string) string) ([]byte, *Config, error) {
	return PrepareSources(base, []DynamicSecretProviderConfig{provider}, enable, getenv)
}

// PrepareSources appends a set of readers to the same snapshot. Keep the original
// bytes intact, even for unknown settings and integers too large for float64.
func PrepareSources(base []byte, providers []DynamicSecretProviderConfig, enable bool, getenv func(string) string) ([]byte, *Config, error) {
	if len(providers) == 0 {
		return nil, nil, errors.New("add at least one source")
	}
	if _, err := Parse(base); err != nil || !bytes.HasPrefix(bytes.TrimSpace(base), []byte("{")) {
		return nil, nil, errors.New("the current configuration must be one valid JSON object without repeated settings")
	}
	rows, err := json.MarshalIndent(providers, "    ", "  ")
	if err != nil {
		return nil, nil, errors.New("could not encode source settings")
	}
	defer secret.Wipe(rows)
	// MarshalIndent encodes this non-empty slice as one array. The destination
	// may already contain entries, so splice only the comma-separated elements.
	plan, err := editSourceField(base, "secret_integrations", "dynamic_providers", bytes.TrimSpace(rows[1:len(rows)-1]))
	if err != nil {
		return nil, nil, err
	}
	if enable {
		original := plan
		plan, err = editSourceField(original, "secrets", "enable_api", nil)
		secret.Wipe(original)
		if err != nil {
			return nil, nil, err
		}
	}
	cfg, err := Parse(plan)
	if err != nil {
		secret.Wipe(plan)
		return nil, nil, errors.New("could not reload the proposed configuration")
	}
	cfg.applyEnv(getenv)
	cfg.normalizeExternalCATypes()
	if !cfg.Secrets.EnableAPI {
		secret.Wipe(plan)
		return nil, nil, errors.New("the secret store is off. Check TRSTCTL_SECRETS_ENABLE_API and use --enable-api only if approved for this installation")
	}
	if err := cfg.Validate(); err != nil {
		secret.Wipe(plan)
		return nil, nil, errors.New("proposed configuration is invalid. Check the current service with --check-config and review the source settings")
	}
	return plan, cfg, nil
}

// Find the original byte range of a member in a typed, duplicate-checked
// object, including escaped or case-aliased keys. A missing key returns
// the insertion point immediately before the closing brace.
func sourceMember(document []byte, field string) (int, int, error) {
	d := json.NewDecoder(bytes.NewReader(document))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return 0, 0, errors.New("expected a configuration object")
	}
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return 0, 0, err
		}
		key, ok := token.(string)
		if !ok {
			return 0, 0, errors.New("expected a setting name")
		}
		offset := int(d.InputOffset())
		if err := d.Decode(&skipConfigValue{}); err != nil {
			return 0, 0, err
		}
		if strings.EqualFold(key, field) {
			stop := int(d.InputOffset())
			colon := bytes.IndexByte(document[offset:stop], ':')
			if colon < 0 {
				return 0, 0, errors.New("missing setting value")
			}
			return offset + colon + 1, stop, nil
		}
	}
	// Keep any whitespace preceding the object in the caller's offsets.
	end := len(bytes.TrimRight(document, " \t\r\n")) - 1
	return end, end, nil
}

func editSourceField(data []byte, section, field string, row []byte) ([]byte, error) {
	start, stop, err := sourceMember(data, section)
	if err != nil {
		return nil, err
	}
	prefix, suffix := "", ""
	if start == stop || bytes.Equal(bytes.TrimSpace(data[start:stop]), []byte("null")) {
		if start == stop {
			prefix = sourceKey(data[:start], section)
		}
		prefix += "{\n    \"" + field + "\": "
		suffix = "\n  }"
	} else {
		a, b, err := sourceMember(data[start:stop], field)
		if err != nil {
			return nil, err
		}
		if a == b {
			prefix = sourceKey(data[start:start+a], field)
		}
		stop = start + b
		start += a
	}
	if row == nil {
		prefix += "true"
	} else {
		old := bytes.TrimSpace(data[start:stop])
		if len(old) > 0 && old[0] == '[' {
			stop = start + bytes.LastIndexByte(data[start:stop], ']')
			start = stop
			if len(bytes.TrimSpace(old[1:len(old)-1])) > 0 {
				prefix += ","
			}
		} else {
			prefix += "["
			suffix = "]" + suffix
		}
		prefix += "\n      "
		suffix = "\n    " + suffix
	}
	out := make([]byte, 0, len(data)+len(prefix)+len(suffix)+len(row))
	out = append(out, data[:start]...)
	out = append(out, prefix...)
	out = append(out, row...)
	out = append(out, suffix...)
	return append(out, data[stop:]...), nil
}

func sourceKey(before []byte, name string) string {
	comma := ","
	if bytes.Equal(bytes.TrimSpace(before), []byte("{")) {
		comma = ""
	}
	return comma + "\n  \"" + name + "\": "
}
