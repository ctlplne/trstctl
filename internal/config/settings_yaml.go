// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// settingsJSON returns the settings file as JSON. One that does not begin with "{" is YAML.
func settingsJSON(data []byte) (settings []byte, fromYAML bool, err error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if text := bytes.TrimSpace(data); len(text) == 0 || text[0] == '{' {
		return data, false, nil
	}
	documents := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := documents.Decode(&document); err != nil {
		return nil, true, err
	}
	if err := documents.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, true, errors.New("the file holds more than one YAML document")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return nil, true, errors.New("the file must hold settings as names and values, for example \"server:\" with \"addr: 127.0.0.1:8443\" under it")
	}
	value, err := yamlValue(document.Content[0])
	if err != nil {
		return nil, true, err
	}
	settings, err = json.Marshal(value)
	return settings, true, err
}

// yamlValue turns one YAML value into what JSON has for it. Text stays as it was written, dates
// among it. Anchors are refused, and so is a name that is given twice.
func yamlValue(node *yaml.Node) (any, error) {
	switch node.Kind {
	case yaml.MappingNode:
		fields := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			name := node.Content[i]
			if name.Kind != yaml.ScalarNode || name.ShortTag() == "!!merge" {
				return nil, fmt.Errorf("line %d: a setting needs a plain name", name.Line)
			}
			if _, twice := fields[name.Value]; twice {
				return nil, fmt.Errorf("line %d: %q appears twice", name.Line, name.Value)
			}
			value, err := yamlValue(node.Content[i+1])
			if err != nil {
				return nil, err
			}
			fields[name.Value] = value
		}
		return fields, nil
	case yaml.SequenceNode:
		items := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			value, err := yamlValue(item)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return items, nil
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!null", "!!bool", "!!int", "!!float":
			var value any
			if err := node.Decode(&value); err != nil {
				return nil, fmt.Errorf("line %d: %w", node.Line, err)
			}
			return value, nil
		}
		return node.Value, nil
	}
	return nil, fmt.Errorf("line %d: anchors and aliases are not supported", node.Line)
}
