// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"testing"

	"trstctl.com/trstctl/internal/privacy"
)

// The search by name, by reference and by whole value replace the person where they stand as a
// complete token, and leave every other byte as it was.
func TestTheRedactionOfStoredTextKeepsEverythingButThePerson(t *testing.T) {
	const tenant, person, gone = "11111111-1111-1111-1111-111111111111", "erin@example.test", "erased:x"
	ref := privacy.SubjectRef(tenant, person)
	for text, want := range map[string]string{
		"delegate:" + person:                 "delegate:" + gone,
		person + " and " + person:            gone + " and " + gone,
		person + ":" + person:                gone + ":" + gone,
		"customer-" + person + "-eu":         "customer-" + gone + "-eu",
		"not" + person:                       "not" + person,
		person + ".invalid, ann@example.org": person + ".invalid, ann@example.org",
	} {
		if got := redactSubjectTokens(tenant, ref, gone, text); got != want {
			t.Errorf("by reference %q: %q, want %q", text, got, want)
		}
		if got := redactNamedTokens(text, person, gone); got != want {
			t.Errorf("by name %q: %q, want %q", text, got, want)
		}
	}
	for text, want := range map[string]string{
		`{"by":"` + person + `","n": 1.50}`:     `{"by":"` + gone + `","n": 1.50}`,
		`{"` + person + `":["` + person + `"]}`: `{"` + gone + `":["` + gone + `"]}`,
		`{"by":"erin\u0040example.test"}`:       `{"by":"` + gone + `"}`,
		`{"note":"\"` + person + `\" left"}`:    `{"note":"\"` + person + `\" left"}`,
	} {
		if got := redactPersonValues(tenant, ref, gone, text); got != want {
			t.Errorf("by value %s: %s, want %s", text, got, want)
		}
	}
	// A name that JSON writes with an escape is found by the name too.
	const quoted = `DOMAIN\erin`
	if got, want := redactNamedTokens(`{"note":"by DOMAIN\\erin today"}`, quoted, gone), `{"note":"by `+gone+` today"}`; got != want {
		t.Errorf("escaped name: %s, want %s", got, want)
	}
}
