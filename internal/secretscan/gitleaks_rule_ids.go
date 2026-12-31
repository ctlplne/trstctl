// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/pelletier/go-toml/v2"

	"trstctl.com/trstctl/internal/safefile"
)

type gitleaksRuleIDSet map[string]struct{}

// Gitleaks loads TOML into Viper, then weakly decodes these fields and merges
// rules by their case-sensitive ID. Parse the document before reading metadata:
// a table marker inside a multiline description is not another active rule.
type gitleaksRuleExtension struct {
	Path          string
	UseDefault    bool
	DisabledRules []string
}

type gitleaksRuleIdentity struct{ ID string }

type gitleaksRuleMetadata struct {
	Extend                     gitleaksRuleExtension
	Rules                      []gitleaksRuleIdentity
	hasForbiddenCustomSettings bool
}

func parseGitleaksRuleMetadata(body []byte) (gitleaksRuleMetadata, error) {
	var document map[string]any
	if err := toml.Unmarshal(body, &document); err != nil {
		// Parser diagnostics can quote the input. Metadata errors must not copy
		// repository content, including a malformed credential, into a response.
		return gitleaksRuleMetadata{}, fmt.Errorf("%w: gitleaks configuration is not valid TOML", ErrInvalidCustomRules)
	}
	extension, _, err := pickGitleaksMetadataField(document, "extend", parseGitleaksRuleExtension)
	if err != nil {
		return gitleaksRuleMetadata{}, err
	}
	rules, _, err := pickGitleaksMetadataField(document, "rules", parseGitleaksRuleIdentities)
	if err != nil {
		return gitleaksRuleMetadata{}, err
	}
	metadata := gitleaksRuleMetadata{Extend: extension, Rules: rules, hasForbiddenCustomSettings: forbiddenCustomGitleaksSettings(document)}
	if metadata.Extend.UseDefault && metadata.Extend.Path != "" {
		return gitleaksRuleMetadata{}, fmt.Errorf("%w: gitleaks configuration cannot extend defaults and a path together", ErrInvalidCustomRules)
	}
	return metadata, nil
}

// Repository configuration keeps its reviewed rule-specific allowances. Only
// caller-supplied additive fragments use this stricter existing policy: their
// settings cannot extend files, allowlist findings or disable inherited rules.
// Walk parsed keys so TOML whitespace, case and escapes cannot hide a setting.
func forbiddenCustomGitleaksSettings(document any) bool {
	pending := []any{document}
	for len(pending) > 0 {
		value := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				switch strings.ToLower(key) {
				case "extend", "allowlist", "allowlists", "disabledrules":
					return true
				}
				pending = append(pending, child)
			}
		case []any:
			pending = append(pending, typed...)
		case []map[string]any:
			for _, child := range typed {
				pending = append(pending, child)
			}
		}
	}
	return false
}

func validateAdditiveCustomGitleaksMetadata(body []byte) error {
	metadata, err := parseGitleaksRuleMetadata(body)
	if err != nil {
		return err
	}
	if metadata.hasForbiddenCustomSettings {
		return fmt.Errorf("%w: custom rules may add rules but may not extend, allowlist, or disable inherited rules", ErrInvalidCustomRules)
	}
	if len(metadata.Rules) == 0 {
		return fmt.Errorf("%w: custom rules must contain at least one rule definition", ErrInvalidCustomRules)
	}
	reserved := gitleaksDefaultRuleIDSet()
	for _, rule := range trstctlRules {
		reserved[rule.ID] = struct{}{}
	}
	for _, rule := range metadata.Rules {
		if _, exists := reserved[rule.ID]; exists {
			return fmt.Errorf("%w: custom rules may add new IDs but may not replace pinned or trstctl rules", ErrInvalidCustomRules)
		}
	}
	return nil
}

func decodeGitleaksMetadataValue[T any](input any) (T, error) {
	var value T
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		Result:           &value,
		WeaklyTypedInput: true,
		DecodeHook:       mapstructure.StringToSliceHookFunc(","),
	})
	if err != nil {
		return value, fmt.Errorf("%w: gitleaks metadata decoder is unavailable", ErrInvalidCustomRules)
	}
	if err := decoder.Decode(input); err != nil {
		return value, fmt.Errorf("%w: gitleaks rule metadata has an invalid shape", ErrInvalidCustomRules)
	}
	return value, nil
}

// Pinned Viper lowercases map keys before decoding. A non-lowercase spelling
// overwrites an existing lowercase key. With several such spellings its map
// iteration can choose different metadata from the same document; native
// observations produced different rule sets in that case. Accept equivalent
// projected metadata, but never report an exact count for conflicting choices.
func pickGitleaksMetadataField[T any](document map[string]any, name string, project func(any) (T, error)) (T, bool, error) {
	var zero T
	var aliases []string
	_, hasLower := document[name]
	for key := range document {
		if key != name && strings.ToLower(key) == name {
			aliases = append(aliases, key)
		}
	}
	if len(aliases) == 0 {
		if !hasLower {
			return zero, false, nil
		}
		value, err := project(document[name])
		return value, true, err
	}
	slices.Sort(aliases)
	first, err := project(document[aliases[0]])
	if err != nil {
		return zero, true, err
	}
	for _, alias := range aliases[1:] {
		value, err := project(document[alias])
		if err != nil {
			return zero, true, err
		}
		if !reflect.DeepEqual(first, value) {
			return zero, true, fmt.Errorf("%w: gitleaks metadata has ambiguous key letter case; use one spelling for each key", ErrInvalidCustomRules)
		}
	}
	return first, true, nil
}

func parseGitleaksRuleExtension(input any) (gitleaksRuleExtension, error) {
	fields, err := decodeGitleaksMetadataValue[map[string]any](input)
	if err != nil {
		return gitleaksRuleExtension{}, err
	}
	path, _, err := pickGitleaksMetadataField(fields, "path", decodeGitleaksMetadataValue[string])
	if err != nil {
		return gitleaksRuleExtension{}, err
	}
	defaults, _, err := pickGitleaksMetadataField(fields, "usedefault", decodeGitleaksMetadataValue[bool])
	if err != nil {
		return gitleaksRuleExtension{}, err
	}
	disabled, _, err := pickGitleaksMetadataField(fields, "disabledrules", decodeGitleaksMetadataValue[[]string])
	if err != nil {
		return gitleaksRuleExtension{}, err
	}
	slices.Sort(disabled)
	disabled = slices.Compact(disabled)
	if len(disabled) == 0 {
		disabled = nil
	}
	return gitleaksRuleExtension{Path: path, UseDefault: defaults, DisabledRules: disabled}, nil
}

func parseGitleaksRuleIdentities(input any) ([]gitleaksRuleIdentity, error) {
	rows, err := decodeGitleaksMetadataValue[[]map[string]any](input)
	if err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for _, row := range rows {
		id, _, err := pickGitleaksMetadataField(row, "id", decodeGitleaksMetadataValue[string])
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(id) == "" {
			return nil, fmt.Errorf("%w: gitleaks rule ID is missing or empty", ErrInvalidCustomRules)
		}
		ids[id] = true
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	slices.Sort(ordered)
	identities := make([]gitleaksRuleIdentity, 0, len(ordered))
	for _, id := range ordered {
		identities = append(identities, gitleaksRuleIdentity{ID: id})
	}
	return identities, nil
}

func gitleaksDefaultRuleIDSet() gitleaksRuleIDSet {
	ids := make(gitleaksRuleIDSet, len(pinnedGitleaksDefaultRuleIDs))
	for _, id := range pinnedGitleaksDefaultRuleIDs {
		ids[id] = struct{}{}
	}
	return ids
}

func (metadata gitleaksRuleMetadata) mergeRuleIDs(inherited gitleaksRuleIDSet) gitleaksRuleIDSet {
	ids := make(gitleaksRuleIDSet, len(inherited)+len(metadata.Rules))
	for id := range inherited {
		ids[id] = struct{}{}
	}
	if metadata.Extend.UseDefault {
		ids = gitleaksDefaultRuleIDSet()
	}
	// The pinned native loader removes disabled inherited rules first. An
	// explicit rule with that ID remains, so add this document's IDs last.
	for _, id := range metadata.Extend.DisabledRules {
		delete(ids, id)
	}
	for _, rule := range metadata.Rules {
		ids[rule.ID] = struct{}{}
	}
	return ids
}

// countGitleaksRules counts the unique rules declared by an already executed
// config. The native scanner still validates and executes the actual patterns.
func countGitleaksRules(configPath string) (int, error) {
	return countGitleaksRulesContext(context.Background(), configPath)
}

func countGitleaksRulesContext(ctx context.Context, configPath string) (int, error) {
	ids, err := readGitleaksRuleIDs(ctx, configPath, true)
	if err != nil {
		return 0, err
	}
	return len(ids), nil
}

// One generated wrapper may load one admitted repository snapshot. Keep the
// existing one-file extension limit and bounded, regular, no-follow reads.
// An unsupported extra path fails rather than returning a partial estimate.
func readGitleaksRuleIDs(ctx context.Context, configPath string, follow bool) (gitleaksRuleIDSet, error) {
	dir, name := filepath.Split(configPath)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("secretscan: open gitleaks config directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	body, err := safefile.ReadRegularFileNoFollow(ctx, root, name, 2<<20)
	if err != nil {
		return nil, fmt.Errorf("secretscan: read gitleaks config to count active rules: %w", err)
	}
	metadata, err := parseGitleaksRuleMetadata(body)
	if err != nil {
		return nil, err
	}
	var inherited gitleaksRuleIDSet
	if metadata.Extend.Path != "" {
		if !follow {
			return nil, fmt.Errorf("%w: gitleaks rule metadata exceeds the one-file extension limit", ErrInvalidCustomRules)
		}
		inherited, err = readGitleaksRuleIDs(ctx, metadata.Extend.Path, false)
		if err != nil {
			return nil, err
		}
	}
	return metadata.mergeRuleIDs(inherited), nil
}
