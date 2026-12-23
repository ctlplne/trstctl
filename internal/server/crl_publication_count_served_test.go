// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
)

// Every publication signs a CA's whole revocation list, once more in shards, and the
// event log keeps each copy for good. So a CA publishes when its list changes: not for
// each certificate it issues, and once for revocations that arrive together. For both the
// built-in CA and one that was created here.
func TestServedRevocationListIsPublishedOnlyWhenItChanges(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	root, operator := servedPrivateRoot(t, h, "list.example.test")
	revoker := seedServedAPIToken(t, ctx, h.store, h.tenant, "list-revoker", []string{"identities:write", "certs:revoke"})
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	published := func() int { return servedEventCount(t, h, projections.EventCRLPublished) }
	issue := func(name string) string {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, key)
		if err != nil {
			t.Fatal(err)
		}
		code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "issue-"+name, map[string]any{
			"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
			"ttl_seconds": int64((24 * time.Hour).Seconds()),
		})
		var leaf struct {
			CertificatePEM string `json:"certificate_pem"`
		}
		if code != http.StatusCreated || json.Unmarshal(body, &leaf) != nil {
			t.Fatalf("issue %s = %d %s", name, code, body)
		}
		info, err := certinfo.Inspect([]byte(leaf.CertificatePEM))
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, info.SHA256Fingerprint)
		if err != nil {
			t.Fatal(err)
		}
		return certificate.ID
	}
	revoke := func(id string) {
		t.Helper()
		if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates/bulk-revoke", revoker, "revoke-"+id,
			map[string]any{"certificate_ids": []string{id}, "reason": "superseded"}); code != http.StatusOK || !strings.Contains(string(body), `"total_revoked":1`) {
			t.Fatalf("revoke = %d %s", code, body)
		}
	}

	drain()
	first := issue("one.list.example.test")
	drain()
	if got := published(); got != 1 {
		t.Fatalf("the first certificate left %d lists, want 1", got)
	}
	second := issue("two.list.example.test")
	issue("three.list.example.test")
	// Such a certificate needs no part of the read model brought up to date, so its command
	// does not take turns with everything that writes: on a busy host it ran out of time.
	if err := h.store.WithProjectionLock(ctx, func(context.Context) error {
		waiting, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		return h.srv.publishManagedAuthorityCRL(waiting, h.tenant, root.ID)
	}); err != nil {
		t.Fatalf("while another operation updates the read model: %v", err)
	}
	drain()
	if got := published(); got != 1 {
		t.Fatalf("two more certificates and no revocation left %d lists, want still 1", got)
	}

	revoke(first)
	revoke(second)
	drain()
	// One full list, its four shards and the delta to the one before.
	if got := published(); got != 7 {
		t.Fatalf("two revocations that arrived together left %d lists, want 7", got)
	}
	resp, err := http.Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + root.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	der, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	list, err := crypto.ParseCRL(der, caCertDER(t, []byte(root.CertificatePEM)))
	if resp.StatusCode != http.StatusOK || err != nil || len(list.RevokedSerials) != 2 {
		t.Fatalf("the served list = %d, %v; want both revoked certificates", resp.StatusCode, err)
	}
	drain()
	if got := published(); got != 7 {
		t.Fatalf("nothing changed, yet the log holds %d lists", got)
	}
}
