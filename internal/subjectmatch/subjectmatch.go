// SPDX-License-Identifier: BUSL-1.1

// Package subjectmatch matches a verified subject or claim against the patterns
// an administrator writes. It is one function, so that every place that limits
// who may use an identity reads a pattern the same way.
package subjectmatch

import "strings"

// Match reports whether value matches pattern. A "*" stands for any run of
// characters, including none and including "/" and ":". Every other character
// stands for itself, and the whole value must match.
func Match(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == value
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	value = value[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		at := strings.Index(value, part)
		if at < 0 {
			return false
		}
		value = value[at+len(part):]
	}
	return strings.HasSuffix(value, last)
}

// Any reports whether value matches one of the patterns. No pattern matches nothing.
func Any(patterns []string, value string) bool {
	for _, pattern := range patterns {
		if Match(pattern, value) {
			return true
		}
	}
	return false
}

// Bounds reports whether pattern limits anything: it holds at least one
// character other than "*".
func Bounds(pattern string) bool { return strings.Trim(pattern, "*") != "" }
