// SPDX-License-Identifier: BUSL-1.1

package aimodel

import (
	"regexp"
	"strings"
)

// pathLike finds a file path or the path of an address: it starts at a root and has more than
// one step. Its slashes are not part of a base64 value, so each step is judged by itself.
var pathLike = regexp.MustCompile(`(^|[\s"'=(\[{,:])((?:[a-z][a-z0-9+.-]*://[^/\s"']+)?(?:/[A-Za-z0-9+_.~%@-]+){2,}/?)`)

// sweepRuns replaces every match of run that accept takes (every match when accept is nil),
// looking at a path one step at a time. A step is a name somebody gave, so it goes only when
// it looks drawn at random or is a long hexadecimal value.
func sweepRuns(text string, run *regexp.Regexp, accept func(string) bool) string {
	replace := func(part string, step bool) string {
		return run.ReplaceAllStringFunc(part, func(found string) string {
			if accept != nil && !accept(found) || step && !looksDrawn(found) && !longHex.MatchString(found) {
				return found
			}
			return "[REDACTED]"
		})
	}
	var out strings.Builder
	done := 0
	for _, at := range pathLike.FindAllStringSubmatchIndex(text, -1) {
		start, end := at[4], at[5]
		out.WriteString(replace(text[done:start], false))
		steps := strings.Split(text[start:end], "/")
		for i := range steps {
			steps[i] = replace(steps[i], true)
		}
		out.WriteString(strings.Join(steps, "/"))
		done = end
	}
	out.WriteString(replace(text[done:], false))
	return out.String()
}
