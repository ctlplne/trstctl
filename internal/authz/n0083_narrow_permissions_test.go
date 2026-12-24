// SPDX-License-Identifier: BUSL-1.1

package authz

import "testing"

// N0083: a response integration can revoke certificates and read or retire
// decoys without holding issuance, approval review or real secret values.
// The broader permissions still include the narrow ones, so existing roles
// keep what they could do.
func TestN0083NarrowRevokeAndDecoyPermissions(t *testing.T) {
	scope := Scope{TenantID: "t1"}
	principal := func(perms ...Permission) Principal {
		return Principal{TenantID: "t1", Grants: []Grant{{Role: Role{Name: "custom", Permissions: perms}, Scope: scope}}}
	}

	soar := principal(CertsRevoke, DecoysRead, DecoysWrite)
	for _, want := range []Permission{CertsRevoke, DecoysRead, DecoysWrite} {
		if !soar.Can(want, scope) {
			t.Errorf("narrow principal cannot %s", want)
		}
	}
	for _, denied := range []Permission{CertsIssue, ApprovalsReview, SecretsRead, SecretsWrite} {
		if soar.Can(denied, scope) {
			t.Errorf("certs:revoke and decoys:* must not grant %s", denied)
		}
	}

	if !principal(CertsIssue).Can(CertsRevoke, scope) {
		t.Error("certs:issue no longer includes certs:revoke")
	}
	if !principal(SecretsRead).Can(DecoysRead, scope) || !principal(SecretsWrite).Can(DecoysWrite, scope) {
		t.Error("secrets:read/write no longer include decoys:read/write")
	}
	if principal(SecretsRead).Can(DecoysWrite, scope) || principal(DecoysWrite).Can(DecoysRead, scope) {
		t.Error("a decoy permission leaked across read and write")
	}

	vocabulary := map[Permission]bool{}
	for _, p := range CustomRoleVocabulary() {
		vocabulary[p] = true
	}
	for _, p := range []Permission{CertsRevoke, DecoysRead, DecoysWrite} {
		if !vocabulary[p] {
			t.Errorf("%s is not grantable to a custom role or token", p)
		}
	}
}

// keys:sign signs digests with managed code-signing keys and changes no key.
// keys:write keeps signing, so tokens made before the split still work.
func TestKeysSignIsNarrowerThanKeysWrite(t *testing.T) {
	scope := Scope{TenantID: "t1"}
	principal := func(perms ...Permission) Principal {
		return Principal{TenantID: "t1", Grants: []Grant{{Role: Role{Name: "custom", Permissions: perms}, Scope: scope}}}
	}
	if sign := principal(KeysSign); !sign.Can(KeysSign, scope) || sign.Can(KeysWrite, scope) {
		t.Fatal("keys:sign must allow signing and nothing that keys:write allows")
	}
	if !principal(KeysWrite).Can(KeysSign, scope) {
		t.Fatal("keys:write must keep allowing signing")
	}
}
