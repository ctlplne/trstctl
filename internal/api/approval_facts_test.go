// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A reviewer of a promotion or a sync reads which secrets change, never their values, and a long
// plan says how many more there are.
func TestSecretsAskedNamesTheChanges(t *testing.T) {
	got := secretsAsked([][2]string{{"prod/db/password", "create"}, {"prod/db/user", "unchanged"}, {"prod/api/key", "update"}})
	want := []string{"asks:secret 1: create prod/db/password", "asks:secret 2: update prod/api/key"}
	if !slices.Equal(got, want) {
		t.Fatalf("= %q", got)
	}
	var many [][2]string
	for range maxFactNames + 3 {
		many = append(many, [2]string{"s", "create"})
	}
	if long := secretsAsked(many); len(long) != maxFactNames+1 || !strings.HasSuffix(long[maxFactNames], "more secrets: 3") {
		t.Fatalf("= %q", long)
	}
}

// The evidence of a migration start holds IDs; its reviewer reads the members and their profiles.
func TestMigrationFactsReadTheMembersOfTheEvidence(t *testing.T) {
	intent := migrationStartApprovalIntent("t", "p", "plan-1", "ca-1", "digest", []migrationGatedMember{{IdentityID: "identity-7"}})
	for _, ref := range intent.EvidenceRefs[2:] {
		if id, _ := migrationMember(ref); id != "identity-7" {
			t.Fatalf("member of %q = %q", ref, id)
		}
	}
	id, profile := migrationMember("asset:a1:identity:identity-9:profile:web-server:profile-id:p:profile-version:1:profile-spec-digest:d:ttl:1/1")
	if id != "identity-9" || profile != "web-server" {
		t.Fatalf("PQC member = %q %q", id, profile)
	}
	if facts := (&API{}).migrationAsked(context.Background(), "t", ApprovalRequestRecord{ResourceKind: "migration_run"}); facts != nil {
		t.Fatalf("facts without a store = %v", facts)
	}
}

// A token is revoked for a leaver only when its subject is one of their whole names.
func TestMatchProviderNameIsNeverAPart(t *testing.T) {
	names := []ProviderName{{Kind: "user name", Value: "omar"}, {Kind: ProviderMailName, Value: "omar@msp.example"}}
	for subject, want := range map[string]string{"omar": "user name", "OMAR@msp.example": ProviderMailName,
		"Omar": "", "omar2": "", "omar@msp.example.org": "", "": ""} {
		if got := matchProviderName(names, subject); got != want {
			t.Errorf("%q matched by %q, want %q", subject, got, want)
		}
	}
}
