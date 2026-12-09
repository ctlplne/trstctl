// SPDX-License-Identifier: BUSL-1.1

package firstrun

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestAdministratorInvitationCodeIsStableOnlyForTheOriginalGrant(t *testing.T) {
	key := bytes.Repeat([]byte{9}, 32)
	original, err := AdministratorInvitationCode(key, "tenant-one", "issuer-one", "member-one", "grant-one")
	if err != nil {
		t.Fatal(err)
	}
	var raw [32]byte
	if n, err := base64.RawURLEncoding.Decode(raw[:], original); err != nil || n != len(raw) {
		t.Fatal("link must carry a 256-bit URL-safe secret")
	}
	again, err := AdministratorInvitationCode(key, "tenant-one", "issuer-one", "member-one", "grant-one")
	if err != nil || !bytes.Equal(again, original) {
		t.Fatal("retry changed the invitation link")
	}
	for _, tc := range []struct{ tenant, issuer, subject, id string }{
		{"tenant-two", "issuer-one", "member-one", "grant-one"},
		{"tenant-one", "issuer-two", "member-one", "grant-one"},
		{"tenant-one", "issuer-one", "member-two", "grant-one"},
		{"tenant-one", "issuer-one", "member-one", "grant-two"},
	} {
		other, err := AdministratorInvitationCode(key, tc.tenant, tc.issuer, tc.subject, tc.id)
		if err != nil || bytes.Equal(other, original) {
			t.Fatal("a different tenant, issuer, subject or invitation must produce a different secret")
		}
	}
	if _, err = AdministratorInvitationCode(key, "tenant-one", "issuer\x00one", "member", "grant"); err == nil {
		t.Fatal("accepted an ambiguous identity binding")
	}
	if _, err = AdministratorInvitationCode(nil, "tenant-one", "issuer", "member", "grant"); err == nil {
		t.Fatal("minted a link without a deployment key")
	}
}

func TestAdministratorAcceptanceReceiptMatchesOnlyTheOriginalRequest(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	digest := AdministratorAcceptanceDigest(key, "tenant", "grant", "member", "command", []byte("fixture phrase"))
	if len(digest) != 32 || !bytes.Equal(digest, AdministratorAcceptanceDigest(key, "tenant", "grant", "member", "command", []byte("fixture phrase"))) {
		t.Fatal("same request did not retain the receipt")
	}
	for _, other := range [][]byte{
		AdministratorAcceptanceDigest(key, "tenant", "grant", "member", "command", []byte("different fixture phrase")),
		AdministratorAcceptanceDigest(key, "tenant", "grant", "member", "command2", []byte("fixture phrase")),
		AdministratorAcceptanceDigest(key, "tenant", "grant", "memberc", "ommand", []byte("fixture phrase")),
		AdministratorAcceptanceDigest(key, "tenant", "other", "member", "command", []byte("fixture phrase")),
		AdministratorAcceptanceDigest(bytes.Repeat([]byte{8}, 32), "tenant", "grant", "member", "command", []byte("fixture phrase")),
	} {
		if bytes.Equal(digest, other) {
			t.Fatal("distinct invitation requests shared a receipt")
		}
	}
}
