// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// C0430: a KMIP client certificate issued by a tenant's managed authority is checked
// against that authority's revocation ledger, so revoking it ends its KMIP access.
func TestKMIPClientStandingCoversManagedAuthorityLeaves(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	scopes := []string{"issuers:write", "issuers:read", "certs:issue", "certs:read", "identities:write"}
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "kmip-ca-operator", scopes)
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "kmip-ca-approver", scopes)
	root := createRolloverRoot(t, h, operator, approver, "kmip managed root", 200*24*time.Hour)
	issued := issueHierarchyLeaf(t, h, operator, root.ID, "client.rollover.example.test", "kmip-managed-leaf")
	leafDER := caCertDER(t, []byte(issued.CertificatePEM))
	info, err := certinfo.Inspect(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	row, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, info.SHA256Fingerprint)
	if err != nil {
		t.Fatalf("managed leaf missing from the inventory: %v", err)
	}

	standing := h.srv.kmipClientCertificateStanding(Deps{Store: h.store})
	if err := standing(ctx, h.tenant, leafDER); err != nil {
		t.Fatalf("a good managed-authority leaf was refused: %v", err)
	}
	code, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", operator,
		"kmip-managed-leaf-revoke", map[string]any{"certificate_ids": []string{row.ID}, "reason": "keyCompromise"})
	if code != http.StatusOK || !strings.Contains(string(raw), `"total_revoked":1`) {
		t.Fatalf("revoke the managed leaf = HTTP %d %s", code, raw)
	}
	if err := standing(ctx, h.tenant, leafDER); err == nil {
		t.Fatal("a revoked managed-authority leaf still passed the KMIP client standing check")
	}
}
