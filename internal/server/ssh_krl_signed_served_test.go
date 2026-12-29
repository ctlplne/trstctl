// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// The signed revocation list carries the signature of the SSH CA key, made in the signer. A
// read of an unchanged list returns the same bytes, and each revocation raises the version. It is
// the plain list of /ssh/krl, which stays without a signature: an agent of an earlier version
// refuses a signed one.
func TestServedSSHRevocationListIsSignedWithTheCAKey(t *testing.T) {
	h := newServedHarnessWithEventOptions(t, config.Protocols{SSH: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}}, nil)
	registerServedTenant(t, h, "signed SSH list tenant")
	token := seedScopedToken(t, h.store, h.tenant, "certs:write", "certs:read")
	resp, err := h.ts.Client().Get(h.ts.URL + "/ssh/ca")
	if err != nil {
		t.Fatal(err)
	}
	authority, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(authority) == 0 {
		t.Fatalf("GET /ssh/ca = %d", resp.StatusCode)
	}

	signedList := func() []byte {
		t.Helper()
		resp, err := h.ts.Client().Get(h.ts.URL + "/ssh/krl/signed")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		list, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /ssh/krl/signed = %d %v", resp.StatusCode, err)
		}
		return list
	}

	var previous uint64
	var previousBytes []byte
	for serial := uint64(21); serial < 24; serial++ {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/ssh/certificates/revoke", token, "signed-list-"+string(rune('a'+serial)), map[string]any{"serial": serial})
		if status != http.StatusOK {
			t.Fatalf("revoke = %d %s", status, body)
		}
		list, plain := signedList(), servedKRL(t, h)
		if !bytes.Equal(crypto.SSHKRLContent(plain), plain) || !bytes.Equal(crypto.SSHKRLContent(list), plain) {
			t.Fatal("the plain list carries a signature, or the signed one is another list")
		}
		if _, err := crypto.VerifySSHKRL(list, authority); err != nil {
			t.Fatalf("the served list is not signed by the CA key: %v", err)
		}
		version, err := sshkrl.Version(list)
		if err != nil || version <= previous {
			t.Fatalf("version %d after %d: %v", version, previous, err)
		}
		if again := signedList(); !bytes.Equal(again, list) {
			t.Fatal("two reads of one list returned different bytes")
		}
		if previousBytes != nil && sshkrl.ContentSHA256(list) == sshkrl.ContentSHA256(previousBytes) {
			t.Fatal("a new revocation left the list's digest as it was")
		}
		parsed, err := sshkrl.ParseRevocations(list)
		if err != nil {
			t.Fatalf("the agent cannot read the signed list: %v", err)
		}
		if parsed.Version != version {
			t.Fatalf("parsed version %d, want %d", parsed.Version, version)
		}
		previous, previousBytes = version, list
	}
	// The digest the fleet compares is the list's own, whoever signed it.
	view, _ := krlFleet(t, h, token)
	if view.Served.SHA256 != sshkrl.ContentSHA256(previousBytes) {
		t.Fatalf("the fleet names digest %s, want %s", view.Served.SHA256, sshkrl.ContentSHA256(previousBytes))
	}
}
