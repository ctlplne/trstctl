// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"encoding/xml"
	"errors"
	"io"
	"slices"
	"strings"
)

// node is one element of a configuration.
type node struct {
	tag      string
	name     string // the name attribute of an entry
	text     string
	src      string // "tpl" for what a template of a Panorama pushed
	children []*node
}

func (n *node) clone() *node {
	out := &node{tag: n.tag, name: n.name, text: n.text, src: n.src}
	for _, c := range n.children {
		out.children = append(out.children, c.clone())
	}
	return out
}

// step is one part of an XPath: a tag, an entry chosen by name, or a member
// chosen by its text.
type step struct {
	tag, name, text string
}

func (s step) matches(n *node) bool {
	return n.tag == s.tag && (s.name == "" || n.name == s.name) && (s.text == "" || n.text == s.text)
}

// parseXPath reads the forms of an XPath that a configuration request uses:
// /tag, /tag[@name='x'] and /member[text()='x']. Anything else is refused.
func parseXPath(path string) ([]step, error) {
	if !strings.HasPrefix(path, "/config") {
		return nil, errors.New("the xpath must start at /config")
	}
	var out []step
	for rest := path; rest != ""; {
		if rest[0] != '/' {
			return nil, errors.New("invalid xpath")
		}
		rest = rest[1:]
		end := strings.IndexAny(rest, "/[")
		if end < 0 {
			end = len(rest)
		}
		s := step{tag: rest[:end]}
		rest = rest[end:]
		if s.tag == "" || strings.ContainsAny(s.tag, "*|()@ '\"") {
			return nil, errors.New("invalid xpath")
		}
		if strings.HasPrefix(rest, "[") {
			var target *string
			switch {
			case strings.HasPrefix(rest, "[@name='"):
				rest, target = rest[len("[@name='"):], &s.name
			case strings.HasPrefix(rest, "[text()='"):
				rest, target = rest[len("[text()='"):], &s.text
			default:
				return nil, errors.New("invalid xpath predicate")
			}
			close := strings.Index(rest, "']")
			if close <= 0 {
				return nil, errors.New("invalid xpath predicate")
			}
			*target, rest = rest[:close], rest[close+2:]
		}
		out = append(out, s)
	}
	return out, nil
}

// find returns the node at path under the root, or nil.
func (n *node) find(path []step) *node {
	if len(path) == 0 || !path[0].matches(n) {
		return nil
	}
	if len(path) == 1 {
		return n
	}
	for _, c := range n.children {
		if found := c.find(path[1:]); found != nil { // #nosec G602 -- a path of one step returned above (CWE-125)
			return found
		}
	}
	return nil
}

// ensure returns the node at path, creating what is missing.
func (n *node) ensure(path []step) *node {
	at := n
	for _, s := range path[1:] {
		i := slices.IndexFunc(at.children, s.matches)
		if i < 0 {
			at.children = append(at.children, &node{tag: s.tag, name: s.name, text: s.text})
			i = len(at.children) - 1
		}
		at = at.children[i]
	}
	return at
}

// merge is the effect of action=set: add what is new, replace what has one value.
func (n *node) merge(element []*node) {
	for _, add := range element {
		i := slices.IndexFunc(n.children, func(c *node) bool {
			if c.tag != add.tag || c.name != add.name {
				return false
			}
			return add.tag != "member" || c.text == add.text
		})
		if i < 0 {
			n.children = append(n.children, add.clone())
			continue
		}
		old := n.children[i]
		old.text = add.text
		old.merge(add.children)
	}
}

func (n *node) remove(path []step) bool {
	if len(path) < 2 {
		return false
	}
	parent := n.find(path[:len(path)-1])
	if parent == nil {
		return false
	}
	before := len(parent.children)
	parent.children = slices.DeleteFunc(parent.children, path[len(path)-1].matches)
	return len(parent.children) != before
}

// parseElements reads the element parameter of a configuration request.
func parseElements(element string) ([]*node, error) {
	dec := xml.NewDecoder(strings.NewReader("<root>" + element + "</root>")) // #nosec G709 -- read token by token, in a stand-in for tests (CWE-502)
	var stack []*node
	var root *node
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("invalid element")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &node{tag: t.Name.Local}
			for _, a := range t.Attr {
				if a.Name.Local == "name" {
					n.name = a.Value
				}
			}
			if len(stack) > 0 {
				stack[len(stack)-1].children = append(stack[len(stack)-1].children, n)
			} else {
				root = n
			}
			stack = append(stack, n)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].text += strings.TrimSpace(string(t))
			}
		}
	}
	if root == nil {
		return nil, errors.New("invalid element")
	}
	return root.children, nil
}

func (n *node) write(b *strings.Builder) {
	b.WriteString("<" + n.tag)
	if n.name != "" {
		b.WriteString(` name="`)
		_ = xml.EscapeText(b, []byte(n.name))
		b.WriteString(`"`)
	}
	if n.src != "" {
		b.WriteString(` src="` + n.src + `"`)
	}
	b.WriteString(">")
	_ = xml.EscapeText(b, []byte(n.text))
	for _, c := range n.children {
		c.write(b)
	}
	b.WriteString("</" + n.tag + ">")
}

func (n *node) child(tag string) *node {
	for _, c := range n.children {
		if c.tag == tag {
			return c
		}
	}
	return nil
}

// at walks child tags and returns nil when one is missing.
func (n *node) at(tags ...string) *node {
	for _, tag := range tags {
		if n == nil {
			return nil
		}
		n = n.child(tag)
	}
	return n
}

func (n *node) value(tags ...string) string {
	if found := n.at(tags...); found != nil {
		return found.text
	}
	return ""
}

func (n *node) members(tags ...string) []string {
	found := n.at(tags...)
	if found == nil {
		return nil
	}
	var out []string
	for _, c := range found.children {
		if c.tag == "member" {
			out = append(out, c.text)
		}
	}
	return out
}

// walk calls visit for the node and everything below it.
func (n *node) walk(visit func(*node)) {
	visit(n)
	for _, c := range n.children {
		c.walk(visit)
	}
}
