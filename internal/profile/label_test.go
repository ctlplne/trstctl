// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

// A profile that is being written has no version, and its name comes beside its body. The
// refusal starts with what the author knows it by, not with an empty name.
func TestProfileRefusalNamesOnlyWhatTheProfileHas(t *testing.T) {
	for spec, want := range map[string]string{
		`{"allowed_key_algorithms":["nonsense"]}`:                          `certificate profile allowed_key_algorithms:`,
		`{"name":"web","allowed_key_algorithms":["nonsense"]}`:             `profile "web" allowed_key_algorithms:`,
		`{"name":"web","version":3,"allowed_key_algorithms":["nonsense"]}`: `profile "web" v3 allowed_key_algorithms:`,
	} {
		if err := ValidateSpec(json.RawMessage(spec)); err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: %v, want it to start with %s", spec, err, want)
		}
	}
}

// Certificate authority specs and code-signing settings spell an algorithm in lower case; a
// profile accepts that spelling, and its allow-list matches it, rather than refusing it.
func TestProfileAcceptsLowerCaseAlgorithmLabel(t *testing.T) {
	if err := ValidateSpec(json.RawMessage(`{"name":"web","allowed_key_algorithms":["ecdsa-p256","rsa-3072"]}`)); err != nil {
		t.Fatalf("lower-case labels refused: %v", err)
	}
	if !keyAlgorithmAllowed([]string{"ecdsa-p256"}, "ECDSA", 256) {
		t.Fatal("a lower-case label did not admit its key")
	}
}

// Subject names belong to a code-signing profile only.
func TestProfileSubjectNamesNeedACodeSigningProfile(t *testing.T) {
	ok := `{"name":"sign","allowed_ekus":["codeSigning"],"allowed_subject_names":["Acme Release Engineering"]}`
	if err := ValidateSpec(json.RawMessage(ok)); err != nil {
		t.Fatalf("a code-signing profile with names: %v", err)
	}
	for _, spec := range []string{
		`{"name":"web","allowed_subject_names":["Acme"]}`,
		`{"name":"sign","allowed_ekus":["codeSigning","serverAuth"],"allowed_subject_names":["Acme"]}`,
		`{"name":"sign","allowed_ekus":["codeSigning"],"allowed_subject_names":[""]}`,
	} {
		if err := ValidateSpec(json.RawMessage(spec)); err == nil {
			t.Errorf("%s: accepted", spec)
		}
	}
}
