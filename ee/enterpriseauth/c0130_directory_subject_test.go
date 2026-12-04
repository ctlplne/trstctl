// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"testing"

	"trstctl.com/trstctl/internal/auth"
)

// C0130: a directory account is one subject whatever spelling the client or
// helper used, and a subject mapping written in another case still binds it.
func TestNTLMAccountSpellingsAreOneSubjectC0130(t *testing.T) {
	want := ""
	for _, account := range []string{`CORP\Alice`, `corp\ALICE`, `alice@corp`, `ALICE@Corp`} {
		claims, ok := ntlmClaims(account, "CORP")
		if !ok {
			t.Fatalf("%s refused", account)
		}
		if want == "" {
			want = claims.Subject
		}
		if claims.Subject != want || claims.Subject != "alice@CORP" {
			t.Fatalf("%s gave subject %q, want %q", account, claims.Subject, "alice@CORP")
		}
	}
	mapper := auth.TenantMapper{SubjectCaseInsensitive: true, Mappings: []auth.TenantMapping{{Subject: "Alice@CORP", TenantID: "11111111-1111-4111-8111-111111111111", Roles: []string{"viewer"}}}}
	if tenant, _, err := mapper.ResolveTenant(auth.Claims{Subject: "alice@CORP"}); err != nil || tenant == "" {
		t.Fatalf("a mapping in another case did not bind: %v", err)
	}
	exact := auth.TenantMapper{Mappings: mapper.Mappings}
	if _, _, err := exact.ResolveTenant(auth.Claims{Subject: "alice@CORP"}); err == nil {
		t.Fatal("an exact mapper matched another case")
	}
}

// C0525: the user part of the helper's account is lower-cased once at sign-in,
// so two spellings of one person never yield two subjects.
func TestC0525NTLMSubjectUserPartIsLowerCased(t *testing.T) {
	a, okA := ntlmClaims(`CORP\Bob.Smith`, "CORP")
	b, okB := ntlmClaims(`corp\BOB.SMITH`, "CORP")
	if !okA || !okB || a.Subject != "bob.smith@CORP" || a.Subject != b.Subject {
		t.Fatalf("subjects %q %q (%v %v), want one lower-case user", a.Subject, b.Subject, okA, okB)
	}
}
