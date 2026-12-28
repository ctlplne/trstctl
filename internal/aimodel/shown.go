// SPDX-License-Identifier: BUSL-1.1

package aimodel

import (
	"regexp"
	"strconv"
	"strings"
)

// sshFingerprint is a key's fingerprint as ssh-keygen prints it. It is public, a person
// compares it whole, and it looks drawn at random.
var sshFingerprint = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}=?(?:$|[^A-Za-z0-9+/=_-])`)

// ShownRedactor is the second net under a text that a person of the installation reads before
// deciding: it strips what has the shape of a key or a token, and keeps what the person has to
// compare, the digests, serial numbers, names, paths and addresses.
func ShownRedactor(text string) string {
	// The scheme of a reference to a stored secret reads like an assignment and is none.
	const reference, held = "secret://", "\x00ref\x00"
	var fingerprints []string
	out := sshFingerprint.ReplaceAllStringFunc(strings.ReplaceAll(text, reference, held), func(found string) string {
		fingerprints = append(fingerprints, found)
		return "\x00fp" + strconv.Itoa(len(fingerprints)-1) + "\x00"
	})
	out = LocalRedactor(out)
	out = sweepRuns(out, longBase64URL, func(run string) bool { return mixedClasses(run) && looksDrawn(run) })
	for i, fingerprint := range fingerprints {
		out = strings.ReplaceAll(out, "\x00fp"+strconv.Itoa(i)+"\x00", fingerprint)
	}
	return strings.ReplaceAll(out, held, reference)
}

// looksDrawn reports whether a long run changes between lower case, upper case and digits as
// often as random text does, and not as seldom as words that are written together.
func looksDrawn(run string) bool {
	if len(strings.TrimRight(run, "=")) < 24 {
		return false
	}
	changes, last := 0, 0
	for i := 0; i < len(run); i++ {
		class := 0
		switch c := run[i]; {
		case c >= '0' && c <= '9':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
		case c >= 'a' && c <= 'z':
			class = 3
		default:
			continue
		}
		if last != 0 && class != last {
			changes++
		}
		last = class
	}
	return changes*10 >= len(run)*3
}

// labeledDigest ends the text before a value that says it is a digest.
var labeledDigest = regexp.MustCompile(`(?i)sha-?(1|256|384|512)[ :=]{1,2}$`)

// ShortenBareHex cuts a long hexadecimal value that nothing says is a digest or an
// identifier: a raw key reads the same. It keeps the first characters, to tell two apart.
func ShortenBareHex(text string) string {
	var out strings.Builder
	done := 0
	for _, at := range longHex.FindAllStringIndex(text, -1) {
		if labeledDigest.MatchString(text[:at[0]]) {
			continue
		}
		out.WriteString(text[done:at[0]])
		out.WriteString(text[at[0]:at[0]+4] + "… (" + strconv.Itoa(at[1]-at[0]) + " characters, not shown)")
		done = at[1]
	}
	out.WriteString(text[done:])
	return out.String()
}
