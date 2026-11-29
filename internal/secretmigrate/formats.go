// SPDX-License-Identifier: BUSL-1.1

package secretmigrate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

const maxDotenvEntries = MaxObjects * 2

var errDotenvValueTooLarge = errors.New("dotenv value exceeds the decoded value bound")

// dotenv: KEY=VALUE lines, optionally "export KEY=VALUE". A double-quoted
// value may span lines and takes \n, \t, \r, \" and \\ escapes; a single-quoted
// one is literal; an unquoted one ends at " #". Comment lines directly above a
// key are its metadata: plain text is the description, "@tags: a, b", "@owner:
// x" and "@exportable: false" (the export could not carry this value) set the
// rest. A blank line ends a comment block.
func parseDotenv(src []byte) ([]entry, error) {
	out, err := readDotenv(src)
	if err != nil {
		wipeEntries(out)
		return nil, err
	}
	return out, nil
}

func wipeEntries(entries []entry) {
	for i := range entries {
		secret.Wipe(entries[i].value)
	}
}

func readDotenv(src []byte) ([]entry, error) {
	var out []entry
	meta := entry{exportable: true}
	line := 1
	for i := 0; i < len(src); {
		end := lineEnd(src, i)
		text := bytes.TrimSpace(bytes.TrimSuffix(src[i:end], []byte("\r")))
		switch {
		case len(text) == 0:
			meta = entry{exportable: true}
			i, line = end+1, line+1
			continue
		case text[0] == '#':
			applyComment(&meta, strings.TrimSpace(string(text[1:])))
			i, line = end+1, line+1
			continue
		}
		text = bytes.TrimPrefix(text, []byte("export "))
		if len(out) >= maxDotenvEntries {
			return out, fmt.Errorf("dotenv has at most %d entries", maxDotenvEntries)
		}
		eq := bytes.IndexByte(text, '=')
		if eq <= 0 {
			return out, fmt.Errorf("line %d is not KEY=VALUE", line)
		}
		e := meta
		e.key, e.line = string(bytes.TrimSpace(text[:eq])), line
		rest := bytes.TrimLeft(text[eq+1:], " \t")
		switch {
		case len(rest) > 0 && rest[0] == '"':
			// The value may span lines: read on from the opening quote, the
			// first quote after the line's '='.
			eqAt := i + bytes.IndexByte(src[i:end], '=')
			open := eqAt + 1 + bytes.IndexByte(src[eqAt+1:end], '"')
			value, consumed, err := doubleQuoted(src[open+1:])
			if err != nil && !errors.Is(err, errDotenvValueTooLarge) {
				return out, fmt.Errorf("line %d: %w", line, err)
			}
			closeAt := open + 1 + consumed
			line += bytes.Count(src[open:closeAt], []byte("\n"))
			end = lineEnd(src, closeAt)
			if trailing := bytes.TrimSpace(src[closeAt:end]); len(trailing) > 0 && trailing[0] != '#' {
				secret.Wipe(value)
				return out, fmt.Errorf("line %d: text after a closing quote", line)
			}
			if errors.Is(err, errDotenvValueTooLarge) {
				e.unsupported = fmt.Sprintf("the value is larger than %d bytes", MaxValueBytes)
			} else {
				e.value = value
			}
		case len(rest) > 0 && rest[0] == '\'':
			closing := bytes.IndexByte(rest[1:], '\'')
			if closing < 0 {
				return out, fmt.Errorf("line %d: unterminated single quote", line)
			}
			if len(rest[1:1+closing]) > MaxValueBytes {
				e.unsupported = fmt.Sprintf("the value is larger than %d bytes", MaxValueBytes)
			} else {
				e.value = append([]byte(nil), rest[1:1+closing]...)
			}
		default:
			if hash := bytes.Index(rest, []byte(" #")); hash >= 0 {
				rest = rest[:hash]
			}
			plain := bytes.TrimSpace(rest)
			if len(plain) > MaxValueBytes {
				e.unsupported = fmt.Sprintf("the value is larger than %d bytes", MaxValueBytes)
			} else {
				e.value = append([]byte(nil), plain...)
			}
		}
		out = append(out, e)
		meta = entry{exportable: true}
		i, line = end+1, line+1
	}
	return out, nil
}

// lineEnd is the index of the newline ending the line that starts at i, or
// len(src).
func lineEnd(src []byte, i int) int {
	if nl := bytes.IndexByte(src[i:], '\n'); nl >= 0 {
		return i + nl
	}
	return len(src)
}

// doubleQuoted reads a double-quoted value up to its closing quote and
// returns it with the number of input bytes consumed (including the quote).
func doubleQuoted(in []byte) ([]byte, int, error) {
	decodedBytes := 0
	closing := -1
loop:
	for i := 0; i < len(in); i++ {
		switch in[i] {
		case '"':
			closing = i
			break loop
		case '\\':
			if i+1 >= len(in) {
				return nil, 0, errors.New("unterminated escape")
			}
			i++
			switch in[i] {
			case 'n', 't', 'r', '"', '\\', '$':
				decodedBytes++
			default:
				decodedBytes += 2
			}
		case '\r':
			// CRLF inside a multiline value reads as LF.
		default:
			decodedBytes++
		}
	}
	if closing < 0 {
		return nil, 0, errors.New("unterminated double quote")
	}
	if decodedBytes > MaxValueBytes {
		return nil, closing + 1, errDotenvValueTooLarge
	}
	out := make([]byte, 0, decodedBytes)
	for i := 0; i < closing; i++ {
		switch in[i] {
		case '\\':
			i++
			switch in[i] {
			case 'n':
				out = append(out, '\n')
			case 't':
				out = append(out, '\t')
			case 'r':
				out = append(out, '\r')
			case '"', '\\', '$':
				out = append(out, in[i])
			default:
				out = append(out, '\\', in[i])
			}
		case '\r':
		default:
			out = append(out, in[i])
		}
	}
	return out, closing + 1, nil
}

// applyComment folds one comment line into the next key's metadata.
func applyComment(meta *entry, text string) {
	switch {
	case commentPrefix(text, "@tags:"):
		rest := text[len("@tags:"):]
		for {
			part, after, more := strings.Cut(rest, ",")
			tag := strings.TrimSpace(part)
			if tag != "" {
				if len(tag) > maxMetaBytes || len(meta.tags) >= maxTags {
					meta.unsupported = "the metadata is larger than the limit"
					break
				}
				meta.tags = append(meta.tags, strings.Clone(tag))
			}
			if !more {
				break
			}
			rest = after
		}
	case commentPrefix(text, "@owner:"):
		owner := strings.TrimSpace(text[len("@owner:"):])
		if len(owner) > maxMetaBytes {
			meta.unsupported = "the metadata is larger than the limit"
		} else {
			meta.owner = strings.Clone(owner)
		}
	case commentPrefix(text, "@exportable:"):
		meta.exportable = !strings.EqualFold(strings.TrimSpace(text[len("@exportable:"):]), "false")
	case text != "":
		separator := 0
		if meta.description != "" {
			separator = 1
		}
		if len(meta.description)+separator+len(text) > maxMetaBytes {
			meta.unsupported = "the metadata is larger than the limit"
			return
		}
		if separator != 0 {
			meta.description += " "
		}
		meta.description += text
	}
}

func commentPrefix(text, prefix string) bool {
	return len(text) >= len(prefix) && strings.EqualFold(text[:len(prefix)], prefix)
}

// node is the shape JSON and YAML share: a map of folders and secrets, a
// record ({"$value": …} with "$description", "$tags", "$owner", "$exportable"),
// a list of records at the top level, or a scalar value.
type node struct {
	kind    int // nodeMap, nodeList, nodeScalar, nodeNull
	keys    []string
	values  []*node
	scalar  []byte
	line    int
	invalid string
}

const (
	nodeMap = iota
	nodeList
	nodeScalar
	nodeNull
)

func (n *node) get(key string) (*node, bool) {
	for i, k := range n.keys {
		if k == key {
			return n.values[i], true
		}
	}
	return nil, false
}

func (n *node) wipe() {
	if n == nil {
		return
	}
	secret.Wipe(n.scalar)
	for _, v := range n.values {
		v.wipe()
	}
}

// entries walks a parsed document into entries.
func entries(root *node) ([]entry, error) {
	var out []entry
	switch root.kind {
	case nodeMap:
		walkMap(root, nil, &out)
	case nodeList:
		for i, rec := range root.values {
			e := recordEntry(rec, nil)
			if e.key == "" && e.unsupported == "" {
				e.unsupported = fmt.Sprintf("record %d has no key", i+1)
			}
			out = append(out, e)
		}
	default:
		root.wipe()
		return nil, errors.New("the document is a map of folders and secrets, or a list of records")
	}
	return out, nil
}

func walkMap(n *node, folder []string, out *[]entry) {
	for i, key := range n.keys {
		v := n.values[i]
		switch {
		case v.kind == nodeMap && isRecord(v):
			e := recordEntry(v, folder)
			e.key = key
			*out = append(*out, e)
		case v.kind == nodeMap:
			walkMap(v, append(append([]string(nil), folder...), key), out)
		case v.kind == nodeList:
			v.wipe()
			*out = append(*out, entry{key: key, folder: folder, line: v.line, unsupported: "a list is not a secret value"})
		default:
			*out = append(*out, entry{key: key, folder: folder, value: v.scalar, null: v.kind == nodeNull,
				exportable: true, line: v.line, unsupported: v.invalid})
			v.scalar = nil
		}
	}
}

// isRecord reports whether a map is one secret with metadata.
func isRecord(n *node) bool {
	for _, k := range n.keys {
		if k == "$value" || k == "$exportable" {
			return true
		}
	}
	return false
}

// recordEntry reads one record: "$value" and "$"-prefixed metadata inside a
// map, or key/value/folder/… fields in a top-level list.
func recordEntry(n *node, folder []string) entry {
	e := entry{folder: folder, exportable: true, line: n.line}
	if n.kind != nodeMap {
		n.wipe()
		e.unsupported = "a record is a map"
		return e
	}
	prefix := "$"
	if _, ok := n.get("$value"); !ok {
		if _, ok := n.get("$exportable"); !ok {
			prefix = "" // a top-level list record
		}
	}
	text := func(name string) string {
		if v, ok := n.get(prefix + name); ok && v.kind == nodeScalar {
			return string(v.scalar) // metadata, not a value
		}
		return ""
	}
	if prefix == "" {
		e.key = text("key")
		if f := text("folder"); f != "" {
			e.folder = append(append([]string(nil), folder...), strings.Split(strings.Trim(f, "/"), "/")...)
		}
	}
	e.description, e.owner = text("description"), text("owner")
	if v, ok := n.get(prefix + "tags"); ok && v.kind == nodeList {
		for _, t := range v.values {
			if t.kind == nodeScalar {
				e.tags = append(e.tags, string(t.scalar))
			}
		}
	}
	if strings.EqualFold(text("exportable"), "false") {
		e.exportable = false
	}
	if v, ok := n.get(prefix + "value"); ok {
		switch v.kind {
		case nodeScalar:
			e.value, v.scalar = v.scalar, nil
			e.unsupported = v.invalid
		case nodeNull:
			e.null = true
		default:
			e.unsupported = "a value is text, not a map or list"
		}
	} else {
		e.null = true
	}
	n.wipe()
	return e
}

// parseJSON walks offsets in the original document. Each subtree is a slice,
// not a copied RawMessage, and string values are decoded into wipeable []byte.
func parseJSON(src []byte) ([]entry, error) {
	if !json.Valid(src) {
		return nil, errors.New("invalid JSON document")
	}
	position, nodes := 0, 0
	root, err := jsonValue(src, &position, 0, &nodes)
	if err != nil {
		root.wipe()
		return nil, err
	}
	skipJSONSpace(src, &position)
	if position != len(src) {
		root.wipe()
		return nil, errors.New("trailing data after the document")
	}
	return entries(root)
}

// maxJSONNodes allows metadata beside 500 secrets but rejects a flood of
// nested arrays or objects before building an unbounded node tree.
const maxJSONNodes = MaxObjects * 64

func jsonValue(src []byte, position *int, depth int, nodes *int) (*node, error) {
	if depth > 32 {
		return nil, errors.New("the document nests deeper than 32 levels")
	}
	if *nodes >= maxJSONNodes {
		return nil, fmt.Errorf("the document has more than %d JSON nodes", maxJSONNodes)
	}
	*nodes = *nodes + 1
	skipJSONSpace(src, position)
	if *position >= len(src) {
		return nil, errors.New("empty JSON value")
	}
	switch src[*position] {
	case '{':
		n := &node{kind: nodeMap}
		*position = *position + 1
		skipJSONSpace(src, position)
		for src[*position] != '}' {
			keyRaw := jsonStringToken(src, position)
			var key string // A field name, never the secret value.
			if err := json.Unmarshal(keyRaw, &key); err != nil {
				n.wipe()
				return nil, err
			}
			skipJSONSpace(src, position)
			*position = *position + 1 // ':'; json.Valid checked the grammar.
			v, err := jsonValue(src, position, depth+1, nodes)
			if err != nil {
				n.wipe()
				return nil, err
			}
			n.keys, n.values = append(n.keys, key), append(n.values, v)
			skipJSONSpace(src, position)
			if src[*position] != ',' {
				break
			}
			*position = *position + 1
			skipJSONSpace(src, position)
		}
		*position = *position + 1 // '}'
		return n, nil
	case '[':
		n := &node{kind: nodeList}
		*position = *position + 1
		skipJSONSpace(src, position)
		for src[*position] != ']' {
			v, err := jsonValue(src, position, depth+1, nodes)
			if err != nil {
				n.wipe()
				return nil, err
			}
			n.values = append(n.values, v)
			skipJSONSpace(src, position)
			if src[*position] != ',' {
				break
			}
			*position = *position + 1
			skipJSONSpace(src, position)
		}
		*position = *position + 1 // ']'
		return n, nil
	case '"':
		value, err := secretjson.UnquoteBytes(jsonStringToken(src, position))
		if err != nil {
			return nil, err
		}
		return &node{kind: nodeScalar, scalar: value}, nil
	case 'n':
		*position += 4 // "null"
		return &node{kind: nodeNull}, nil
	default:
		// A number or boolean is stored as its text.
		start := *position
		for *position < len(src) && !jsonValueDelimiter(src[*position]) {
			*position = *position + 1
		}
		return &node{kind: nodeScalar, scalar: append([]byte(nil), src[start:*position]...)}, nil
	}
}

func skipJSONSpace(src []byte, position *int) {
	for *position < len(src) && (src[*position] == ' ' || src[*position] == '\n' || src[*position] == '\r' || src[*position] == '\t') {
		*position = *position + 1
	}
}

// jsonStringToken returns the exact quoted bytes. It never converts a secret
// value into a Go string; secretjson.UnquoteBytes decodes that token to []byte.
func jsonStringToken(src []byte, position *int) []byte {
	start := *position
	*position = *position + 1
	for *position < len(src) {
		switch src[*position] {
		case '\\':
			*position += 2
		case '"':
			*position = *position + 1
			return src[start:*position]
		default:
			*position = *position + 1
		}
	}
	return src[start:*position] // json.Valid made this case unreachable.
}

func jsonValueDelimiter(b byte) bool {
	return b == ',' || b == '}' || b == ']' || b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// parseYAML reads a YAML document. Block scalars carry multiline values. A
// YAML library holds scalars as Go strings while it parses; each is copied to
// []byte as soon as it is reached.
func parseYAML(src []byte) ([]entry, error) {
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var doc, extra yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	if err := dec.Decode(&extra); err != io.EOF || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("a source is one YAML document")
	}
	root, err := yamlNode(doc.Content[0], 0)
	if err != nil {
		root.wipe()
		return nil, err
	}
	return entries(root)
}

func yamlNode(y *yaml.Node, depth int) (*node, error) {
	if depth > 32 {
		return nil, errors.New("the document nests deeper than 32 levels")
	}
	switch y.Kind {
	case yaml.MappingNode:
		n := &node{kind: nodeMap, line: y.Line}
		for i := 0; i+1 < len(y.Content); i += 2 {
			v, err := yamlNode(y.Content[i+1], depth+1)
			if err != nil {
				n.wipe()
				return nil, err
			}
			n.keys, n.values = append(n.keys, y.Content[i].Value), append(n.values, v)
		}
		return n, nil
	case yaml.SequenceNode:
		n := &node{kind: nodeList, line: y.Line}
		for _, c := range y.Content {
			v, err := yamlNode(c, depth+1)
			if err != nil {
				n.wipe()
				return nil, err
			}
			n.values = append(n.values, v)
		}
		return n, nil
	case yaml.ScalarNode:
		if y.Tag == "!!null" {
			return &node{kind: nodeNull, line: y.Line}, nil
		}
		n := &node{kind: nodeScalar, line: y.Line, scalar: []byte(y.Value)}
		if y.Tag == "!!binary" {
			n.invalid = "a binary value is not supported; export it as text"
		}
		return n, nil
	case yaml.AliasNode:
		return nil, errors.New("YAML aliases are not supported; export each value in place")
	default:
		return nil, errors.New("unsupported YAML node")
	}
}
