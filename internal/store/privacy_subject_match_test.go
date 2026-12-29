// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"unicode"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

func TestPrivacySubjectSelectorsMatchValuesAndCompleteTokens(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Privacy fixture"}); err != nil {
		t.Fatal(err)
	}
	ownerOther, ownerSubject := uuid(tenantA, 8101), uuid(tenantA, 8102)
	ownerUnicode := uuid(tenantA, 8107)
	identityOther, identitySubject := uuid(tenantA, 8103), uuid(tenantA, 8104)
	attestationOther, attestationSubject := uuid(tenantA, 8105), uuid(tenantA, 8106)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO owners (tenant_id, id, kind, name) VALUES
			($1, $2, 'Service', 'malice'), ($1, $3, 'Service', 'alice'),
			($1, $4, 'Service', '½alice')`,
			tenantA, ownerOther, ownerSubject, ownerUnicode); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO identities (tenant_id, id, kind, name, owner_id, attributes) VALUES
			($1, $4, 'x509', 'unrelated', $2, '{"alice":"unrelated"}'::jsonb),
			($1, $5, 'x509', 'related', $3, '{"contact":"alice"}'::jsonb)`,
			tenantA, ownerOther, ownerSubject, identityOther, identitySubject); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO attestations (tenant_id, id, kind, evidence) VALUES
			($1, $2, 'fixture', '{"alice":"unrelated"}'::jsonb),
			($1, $3, 'fixture', '{"actor":"alice"}'::jsonb)`,
			tenantA, attestationOther, attestationSubject)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	exported, err := s.SelectPrivacySubjectExport(ctx, tenantA, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(exported.Owners) != 1 || exported.Owners[0].ID != ownerSubject ||
		len(exported.Identities) != 1 || exported.Identities[0].ID != identitySubject ||
		len(exported.Attestations) != 1 || exported.Attestations[0].ID != attestationSubject {
		t.Fatalf("export selected unrelated records: owners=%+v identities=%+v attestations=%+v",
			exported.Owners, exported.Identities, exported.Attestations)
	}

	erasure, err := s.SelectPrivacySubjectErasure(ctx, tenantA, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(erasure.Selectors.OwnerIDs) != 1 || erasure.Selectors.OwnerIDs[0] != ownerSubject ||
		len(erasure.Selectors.IdentityIDs) != 1 || erasure.Selectors.IdentityIDs[0] != identitySubject ||
		len(erasure.Selectors.AttestationIDs) != 1 || erasure.Selectors.AttestationIDs[0] != attestationSubject {
		t.Fatalf("erasure selected unrelated records: %+v", erasure.Selectors)
	}
	erasure.RequestedByRef = privacy.SubjectRef(tenantA, "privacy-admin")
	erasure.Reason = "data subject request"
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyPrivacySubjectErasedTx(ctx, tx, erasure)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var name, attributes, evidence string
		if err := tx.QueryRow(ctx, `SELECT name FROM owners WHERE tenant_id = $1 AND id = $2`,
			tenantA, ownerOther).Scan(&name); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT attributes::text FROM identities WHERE tenant_id = $1 AND id = $2`,
			tenantA, identityOther).Scan(&attributes); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT evidence::text FROM attestations WHERE tenant_id = $1 AND id = $2`,
			tenantA, attestationOther).Scan(&evidence); err != nil {
			return err
		}
		if name != "malice" || attributes != `{"alice": "unrelated"}` || evidence != `{"alice": "unrelated"}` {
			t.Errorf("unrelated records changed: name=%q attributes=%q evidence=%q", name, attributes, evidence)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestPrivacySubjectSelectorsRequireSpecificSubject(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.SelectPrivacySubjectExport(ctx, tenantA, "{"); err == nil {
		t.Fatal("export accepted a structural character as a subject")
	}
	if _, err := s.SelectPrivacySubjectErasure(ctx, tenantA, "e"); err == nil {
		t.Fatal("erasure accepted a single character as a subject")
	}
}

func TestPrivacySubjectTextMatcherFollowsHistoryBoundary(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	cases := []struct{ value, subject string }{
		{"malice", "alice"},
		{"alice", "alice"},
		{"alice-name", "alice"},
		{"alice@example.com", "alice"},
		{"owner alice, reviewer", "alice"},
		{"erased:abcdef012345", "erased"},
		{"erased:abcdef012345", "abc"},
		{"éééalice", "alice"},
		{"ééé alice", "alice"},
		{"alice猫", "alice"},
		{"½alice", "alice"},
		{"alice🙂", "alice"},
		{"alice\u0301", "alice"},
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		for _, tc := range cases {
			var got, underC bool
			if err := tx.QueryRow(ctx, `SELECT privacy_subject_text_match($1::text, $2::text),
				privacy_subject_text_match($1::text COLLATE "C", $2::text)`,
				tc.value, tc.subject).Scan(&got, &underC); err != nil {
				return err
			}
			want := events.PrivacyFreeTextContainsSubject(tc.value, tc.subject)
			if got != want {
				t.Errorf("text matcher for %q and %q = %t, want %t", tc.value, tc.subject, got, want)
			}
			if underC != want {
				t.Errorf("C collation matcher for %q and %q = %t, want %t", tc.value, tc.subject, underC, want)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Keep the database's immutable range literal in step with the Go toolchain.
// A change in the Unicode tables needs a new migration for existing installs.
func TestPrivacyTokenCodepointsMatchHistoryUnicode(t *testing.T) {
	var ranges []string
	var first rune
	inRange := false
	for r := rune(0); r <= unicode.MaxRune+1; r++ {
		inside := r <= unicode.MaxRune && !events.PrivacyFreeTextContainsSubject(string(r)+"alice", "alice")
		if inside && !inRange {
			first = r
		} else if !inside && inRange {
			ranges = append(ranges, fmt.Sprintf("[%d,%d)", first, r))
		}
		inRange = inside
	}
	want := "{" + strings.Join(ranges, ",") + "}"
	s := newStore(t)
	var equal bool
	if err := s.WithTenant(t.Context(), tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT privacy_subject_token_codepoints() = $1::int4multirange`, want).Scan(&equal)
	}); err != nil {
		t.Fatal(err)
	}
	if !equal {
		t.Errorf("database subject token set differs from Go Unicode %s; expected %s", unicode.Version, want)
	}
}

// The boundaries that a reader with only the reference of a subject tries are those at which
// the history replaces the subject itself.
func TestPrivacyTokenBoundariesFindTheSubjectWhereTheHistoryDoes(t *testing.T) {
	for _, tc := range []struct {
		value, subject string
		found          bool
	}{
		{"pam-person:devon", "devon", true},
		{"approved by mira, devon", "devon", true},
		{"pam-reach:ssh|web-1|user|opened|a235p-admin,mira|a-1|2026-12-01", "a235p-admin", true},
		{"mail to devon@corp.example now", "devon@corp.example", true},
		{"mail to devon@corp.example now", "devon", false},
		{"devonshire", "devon", false},
		{"½devon", "devon", false},
	} {
		starts, ends := events.PrivacyTokenBoundaries(tc.value)
		found := false
		for _, start := range starts {
			for _, end := range ends {
				found = found || start < end && tc.value[start:end] == tc.subject
			}
		}
		if found != tc.found {
			t.Errorf("%q in %q: found %v, want %v", tc.subject, tc.value, found, tc.found)
		}
	}
}
