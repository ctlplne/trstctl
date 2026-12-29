// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/crypto"
)

// askedPrefix marks the evidence of an approval request that says in plain words what was
// asked.
const askedPrefix = approvalresource.AskedPrefix

const mcpQuotedValueSize = 256

// askedCertificateRequest reads a certificate request among the arguments. It is public, and
// the names in it, not the object that it is sent for, are what the approval certifies. A
// value that is more than exactly one request is not read as one: the rest would go unread.
func (a *API) askedCertificateRequest(value string) ([]string, bool) {
	if _, err := crypto.PublicCSRDER([]byte(value)); err != nil {
		return nil, false
	}
	_, info, err := crypto.ParsePublicCSRPEMWithInspector([]byte(value), a.inspectSubjectCSR())
	if err != nil {
		return []string{askedPrefix + "certificate request: cannot be read"}, true
	}
	return append([]string{askedPrefix + "certificate request: signs a key of the requester for the names below"}, csrAsked(info)...), true
}

// mcpAskedValueSize ends a text that stands beside a decision in one line.
const mcpAskedValueSize = 160

// mcpPlainText makes a text of somebody else safe to read beside a decision: one line, no
// characters that hide or reorder others, and an end.
func mcpPlainText(value string) string { return mcpCleanText(value, mcpAskedValueSize) }

// mcpQuoted cleans a name that the tenant's own objects carry, for return as the
// value of a field of its own. It is the same cleaning, with room for a DNS name,
// after the redactor has taken out anything shaped like a key or a token.
func mcpQuoted(value string) string {
	return mcpCleanText(mcpEmailAddress.ReplaceAllString(aimodel.DefaultRedactor(value), "[address]"), mcpQuotedValueSize)
}

// mcpEmailAddress finds a personal address inside a name.
var mcpEmailAddress = regexp.MustCompile(`[^\s@<>"']+@[^\s@<>"']+`)

// mcpCleanText is mcpPlainText with the length given.
func mcpCleanText(value string, limit int) string {
	value = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(value, "�"), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	value = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cf, unicode.Co, unicode.Cs) {
			return -1
		}
		return r
	}, value)
	if utf8.RuneCountInString(value) > limit {
		value = string([]rune(value)[:limit]) + "…"
	}
	return value
}

// approvalAsked is one argument of a request, for a person to read.
type approvalAsked struct {
	Argument string `json:"argument"`
	Text     string `json:"text"`
}

func askedFromEvidence(refs []string) []approvalAsked {
	var asked []approvalAsked
	// Evidence is kept sorted as text; a reader wants entry 2 before entry 10.
	for _, ref := range slices.SortedStableFunc(slices.Values(refs), compareAsked) {
		line, ok := strings.CutPrefix(ref, askedPrefix)
		if !ok {
			continue
		}
		argument, value, _ := strings.Cut(line, ": ")
		asked = append(asked, approvalAsked{Argument: argument, Text: value})
	}
	return asked
}

// compareAsked orders lines as text with numbers read as numbers.
func compareAsked(a, b string) int {
	for a != "" && b != "" {
		x, y := leadingDigits(a), leadingDigits(b)
		if x > 0 && y > 0 {
			m, n := strings.TrimLeft(a[:x], "0"), strings.TrimLeft(b[:y], "0")
			if c := cmp.Or(cmp.Compare(len(m), len(n)), cmp.Compare(m, n)); c != 0 {
				return c
			}
			a, b = a[x:], b[y:]
			continue
		}
		if a[0] != b[0] {
			return cmp.Compare(a[0], b[0])
		}
		a, b = a[1:], b[1:]
	}
	return cmp.Compare(len(a), len(b))
}

func leadingDigits(s string) int {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	return n
}

// withoutErasedSubject masks the data subject of an erasure in the lines that
// say what was asked. An erasure rewrites every record that names its subject,
// the approval request that asks for it among them; a request that names the
// subject would be rewritten while it is being spent. The reviewer sees which
// subject it is by its masked form and the review it names.
func withoutErasedSubject(lines []string, body []byte) []string {
	var request struct {
		Subject string `json:"subject"`
	}
	if json.Unmarshal(body, &request) != nil || strings.TrimSpace(request.Subject) == "" {
		return lines
	}
	subject := strings.TrimSpace(request.Subject)
	masked := maskedSubject(subject)
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = strings.ReplaceAll(line, mcpPlainText(subject), masked)
		out[i] = strings.ReplaceAll(out[i], subject, masked)
	}
	return out
}

// maskedSubject keeps the first character of a subject and its domain, if it
// has one, and hides the rest.
func maskedSubject(subject string) string {
	local, domain, hasDomain := strings.Cut(subject, "@")
	first, _ := utf8.DecodeRuneInString(local)
	masked := string(first) + "***"
	if hasDomain {
		masked += "@" + domain
	}
	return masked
}
