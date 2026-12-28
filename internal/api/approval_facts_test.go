// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/migration"
)

// A reviewer of a promotion or a sync reads which secrets change, from which version, and never
// their values. What stays as it is is left out.
func TestPlansNameTheirChanges(t *testing.T) {
	got := promotionAsked([]secretPromotionItem{
		{SourceName: "dev/db/password", SourceVersion: 4, TargetName: "prod/db/password", Action: "create"},
		{SourceName: "dev/db/user", SourceVersion: 1, TargetName: "prod/db/user", TargetVersion: 1, Action: secretPromotionUnchanged},
		{SourceName: "dev/api/key", SourceVersion: 7, TargetName: "prod/api/key", TargetVersion: 6, Action: "update"},
	})
	want := []string{"asks:secret 1 of 2: create prod/db/password from dev/db/password (version 4)",
		"asks:secret 2 of 2: update prod/api/key (now version 6) from dev/api/key (version 7)"}
	if !slices.Equal(got, want) {
		t.Fatalf("promotion = %q", got)
	}
	got = scopedSyncAsked([]secretScopedSyncItem{
		{Key: "DB_PASSWORD", SourceName: "prod/db/password", SourceVersion: 4, Action: "update"},
		{Key: "DB_USER", SourceName: "prod/db/user", SourceVersion: 1, Action: scopedSyncUnchanged},
		{Key: "OLD_KEY", Action: "delete"},
	})
	want = []string{"asks:key 1 of 2: update DB_PASSWORD from prod/db/password (version 4)", "asks:key 2 of 2: delete OLD_KEY"}
	if !slices.Equal(got, want) {
		t.Fatalf("sync = %q", got)
	}
}

// The evidence of a migration start holds IDs; its reviewer reads the members and their profiles.
func TestMigrationFactsReadTheMembersOfTheEvidence(t *testing.T) {
	intent := migrationStartApprovalIntent("t", "p", "plan-1", "ca-1", "digest", []migrationGatedMember{{IdentityID: "identity-7",
		PredecessorCertificateID: "old-7", PredecessorFingerprint: "ab", ProtectedBy: "The rule covers it."}})
	for _, ref := range intent.EvidenceRefs[2:] {
		if id, _, replaced := migrationMember(ref); id != "identity-7" || replaced != "old-7" {
			t.Fatalf("member of %q = %q, replaces %q", ref, id, replaced)
		}
	}
	if want := []string{"asks:why a second person: The rule covers it."}; !slices.Equal(intent.Facts, want) {
		t.Fatalf("facts = %q, want %q", intent.Facts, want)
	}
	// The signature of a member's certificate finds the approval of exactly this member.
	use := migration.ApprovalUse{EvidenceRefs: intent.EvidenceRefs}
	if !use.CoversMember("identity-7", "old-7") || use.CoversMember("identity-7", "old-8") || use.CoversMember("identity-8", "old-7") {
		t.Fatalf("the approval %q does not name its member alone", intent.EvidenceRefs)
	}
	if got := withFurtherNames("two.shop.test", []string{"two.shop.test", "pay.test"}); got != "two.shop.test, pay.test" {
		t.Fatalf("names = %q", got)
	}
	id, profile, _ := migrationMember("asset:a1:identity:identity-9:profile:web-server:profile-id:p:profile-version:1:profile-spec-digest:d:ttl:1/1")
	if id != "identity-9" || profile != "web-server" {
		t.Fatalf("PQC member = %q %q", id, profile)
	}
	if facts := (&API{}).migrationAsked(context.Background(), "t", ApprovalRequestRecord{ResourceKind: "migration_run"}); facts != nil {
		t.Fatalf("facts without a store = %v", facts)
	}
}

// A token is revoked for a leaver only when its subject is one of their whole names.
func TestMatchProviderNameIsNeverAPart(t *testing.T) {
	names := []ProviderName{{Kind: "user name", Name: "omar"}, {Kind: ProviderMailName, Name: "omar@msp.example"}}
	for subject, want := range map[string]string{"omar": "user name", "OMAR@msp.example": ProviderMailName,
		"Omar": "", "omar2": "", "omar@msp.example.org": "", "": ""} {
		if got := matchProviderName(names, subject); got != want {
			t.Errorf("%q matched by %q, want %q", subject, got, want)
		}
	}
}
