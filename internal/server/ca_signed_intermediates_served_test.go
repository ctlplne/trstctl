// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A CA certificate that a served CA signs for a key held elsewhere is kept: it is a row in
// that CA's ledger and in the inventory, the CA's page lists it with who allowed it, and
// revoking it takes a second person and then shows on the CA's CRL and OCSP answers.
func TestServedSignedIntermediateIsKeptListedAndRevoked(t *testing.T) {
	ossl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skipf("stock OpenSSL is required to check the CRL and OCSP answers: %v", err)
	}
	dir := t.TempDir()
	h := newServedHarnessWithEventOptions(t, config.Protocols{}, []events.OpenOption{events.WithRequiredPrivacyEventPolicies()}, func(d *Deps) {
		d.HierarchyRevocationBaseURL = "https://status.example.test"
	})
	registerServedTenant(t, h, "signed intermediate tenant")
	ctx := context.Background()
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-operator", []string{
		"issuers:write", "issuers:read", "certs:issue", "certs:read", "certs:revoke", "identities:write", "identities:read"})
	custodianOne := seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-custodian-one", []string{"issuers:write", "issuers:read", "certs:issue"})
	custodianTwo := seedServedAPIToken(t, ctx, h.store, h.tenant, "mesh-custodian-two", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "mesh root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"mesh.example.test"}, "signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "mesh-root-ceremony")
	approveCACeremony(t, h, custodianOne, rootCeremony.ID, 1, "mesh-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "mesh-root-create")
	rootDER := caCertDER(t, []byte(root.CertificatePEM))

	meshKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(meshKey.Destroy)
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "mesh issuing ca"}, meshKey)
	if err != nil {
		t.Fatal(err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	interSpec := map[string]any{
		"common_name": "mesh issuing ca", "max_path_len": 0, "ttl_seconds": int64((30 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"mesh.example.test"}, "extended_key_usages": []string{"serverAuth"},
	}
	ceremony := createCACeremonyWithCSR(t, h, operator, root.ID, csrPEM, interSpec, 2, "mesh-inter-ceremony")
	approveCACeremony(t, h, custodianOne, ceremony.ID, 1, "mesh-inter-approval-one")
	approveCACeremony(t, h, custodianTwo, ceremony.ID, 2, "mesh-inter-approval-two")
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/intermediates/csr", operator, "mesh-inter-sign",
		map[string]any{"ceremony_id": ceremony.ID, "csr_pem": csrPEM, "spec": interSpec})
	if code != http.StatusCreated {
		t.Fatalf("sign the CA certificate = %d %s", code, body)
	}
	var issued api.CAIssuedIntermediate
	if err := json.Unmarshal(body, &issued); err != nil || issued.CertificateID == "" || issued.Serial == "" {
		t.Fatalf("the answer does not name the inventory record: %v %s", err, body)
	}
	signedDER := caCertDER(t, []byte(issued.CertificatePEM))
	signedInfo, err := certinfo.Inspect(signedDER)
	if err != nil || !signedInfo.IsCA {
		t.Fatalf("signed certificate = %+v %v; want a CA certificate", signedInfo, err)
	}

	// One event wrote the CA's ledger row and the inventory row.
	ledger, found, err := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, store.StoredSerial(issued.Serial))
	if err != nil || !found || ledger.Revoked() {
		t.Fatalf("the CA's ledger has no live row for the CA certificate: %+v found=%v err=%v", ledger, found, err)
	}
	row, err := h.store.GetCertificate(ctx, h.tenant, issued.CertificateID)
	if err != nil || row.Fingerprint != signedInfo.SHA256Fingerprint || row.Source != "ca-signed" || row.KeyOrigin != "requester" {
		t.Fatalf("inventory row = %+v err=%v; want the exact certificate, key from the requester", row, err)
	}
	if signed, err := h.store.CASignedCertificateIDs(ctx, h.tenant, []string{row.ID}); err != nil || !signed[row.ID] {
		t.Fatalf("the inventory row is not marked as signed for an outside key: %v %v", signed, err)
	}

	// The CA's page lists it, with who opened and who approved the ceremony.
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/"+root.ID+"/signed-intermediates?limit=1", operator, "", nil)
	var list api.CASignedIntermediateList
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 {
		t.Fatalf("list = %d %s", code, body)
	}
	item := list.Items[0]
	if item.CertificateID != issued.CertificateID || item.Status != "active" || item.MaxPathLen != 0 ||
		len(item.PermittedDNSDomains) != 1 || item.PermittedDNSDomains[0] != "mesh.example.test" ||
		item.CeremonyID != ceremony.ID || item.CeremonyOpenedBy == "" || len(item.CeremonyApprovedBy) != 2 ||
		!strings.Contains(item.CertificatePEM, "BEGIN CERTIFICATE") || list.Before.Count != 0 {
		t.Fatalf("listed item = %+v before=%+v", item, list.Before)
	}

	// A signing from before certificates were kept shows as a count and a date, not as a row.
	if _, err := h.log.Append(ctx, events.Event{Type: projections.EventCAIntermediateCSRIssued, TenantID: h.tenant,
		Data: []byte(`{"ca_id":"` + root.ID + `","serial":"abc123","subject":"CN=old mesh ca","ceremony_id":"` + ceremony.ID + `","csr_sha256":"` + strings.Repeat("a", 64) + `"}`)}); err != nil {
		t.Fatalf("append a version 1 signing: %v", err)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/"+root.ID+"/signed-intermediates", operator, "", nil)
	list = api.CASignedIntermediateList{}
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 ||
		list.Before.Count != 1 || list.Before.OldestSerial != "ABC123" && list.Before.OldestSerial != "abc123" || list.Before.CompleteSince == nil {
		t.Fatalf("list with an earlier signing = %d %s", code, body)
	}
	if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, "abc123"); err != nil || found {
		t.Fatalf("a version 1 event got a ledger row: found=%v err=%v", found, err)
	}

	// A rebuild gives the same rows.
	if err := projections.New(h.store).Rebuild(ctx, h.log); err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, store.StoredSerial(issued.Serial)); err != nil || !found {
		t.Fatalf("a rebuild lost the ledger row: found=%v err=%v", found, err)
	}
	again, err := h.store.GetCertificate(ctx, h.tenant, issued.CertificateID)
	if err != nil || again.Fingerprint != row.Fingerprint || again.Source != "ca-signed" {
		t.Fatalf("a rebuild changed the inventory row: %+v %v", again, err)
	}

	// The CA's status endpoints answer "good" before the revocation.
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	rootPEM := write("root.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	crlURL := h.ts.URL + "/crl/" + h.tenant + "/authorities/" + root.ID
	ocspURL := h.ts.URL + "/ocsp/" + h.tenant + "/authorities/" + root.ID
	ocspRequest, err := crypto.BuildOCSPRequestForSerial(rootDER, issued.Serial)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := crypto.ParseOCSPResponse(fetchServedBytes(t, ocspURL, "application/ocsp-request", ocspRequest), rootDER); err != nil || status.Status != crypto.OCSPGood {
		t.Fatalf("OCSP before revocation = %+v %v; want good", status, err)
	}

	// Revoking it takes a second person who decides a CA's own work, whatever the tenant's setting.
	revoke := func(key string) (int, []byte) {
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", operator, key,
			map[string]any{"certificate_ids": []string{issued.CertificateID}, "reason": "caCompromise"})
	}
	code, body = revoke("mesh-inter-revoke")
	var refusal revocationSetRefusal
	if code != http.StatusForbidden || json.Unmarshal(body, &refusal) != nil || refusal.ApprovalRequest == "" {
		t.Fatalf("revocation without a second person = %d %s; want 403 with an approval request", code, body)
	}
	request, err := h.store.GetOperationApproval(ctx, h.tenant, refusal.ApprovalRequest)
	if err != nil {
		t.Fatal(err)
	}
	if request.Action != projections.RevocationSetActionCACertificates ||
		!strings.Contains(request.ResourceName, "key that trstctl does not hold") ||
		!strings.Contains(request.ResourceName, "every certificate below it") ||
		!strings.Contains(request.ResourceName, "trstctl knows 0 of them") {
		t.Fatalf("the review does not say what the revocation reaches: %+v", request)
	}
	if ledger, _, _ := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, store.StoredSerial(issued.Serial)); ledger.Revoked() {
		t.Fatal("a revocation that waits for a second person revoked the certificate")
	}
	// Somebody who decides certificates but not a CA's work cannot approve it.
	certsOnly := seedServedAPIToken(t, ctx, h.store, h.tenant, "certs-only-reviewer", []string{"certs:issue", "identities:read"})
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+refusal.ApprovalRequest+"/approvals", certsOnly,
		"certs-only-approve", map[string]any{"intent_digest": request.IntentDigest, "reason": "looks fine"}); status == http.StatusOK {
		t.Fatalf("a reviewer without the right to decide a CA's work approved it: %s", raw)
	}
	for name, token := range map[string]string{"custodian-one": custodianOne, "custodian-two": custodianTwo} {
		if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/approval-requests/"+refusal.ApprovalRequest+"/approvals", token,
			name+"-approve", map[string]any{"intent_digest": request.IntentDigest, "reason": "the mesh key is lost"}); status != http.StatusOK {
			t.Fatalf("%s approves = %d %s", name, status, raw)
		}
	}
	code, body = revoke("mesh-inter-revoke")
	if code != http.StatusOK || !strings.Contains(string(body), `"total_revoked":1`) {
		t.Fatalf("revocation after approval = %d %s", code, body)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}

	// The signing CA's CRL lists it and its OCSP answer says revoked; OpenSSL agrees.
	crlDER := fetchServedBytes(t, crlURL, "", nil)
	if info, err := crypto.ParseCRL(crlDER, rootDER); err != nil || !serialListed(info.RevokedSerials, issued.Serial) {
		t.Fatalf("CRL after revocation = %+v %v", info, err)
	}
	crlPath := write("root.crl", crlDER)
	if out := runServedOpenSSL(t, ossl, "crl", "-inform", "DER", "-in", crlPath, "-CAfile", rootPEM, "-noout", "-text"); !strings.Contains(out, "Revoked Certificates") ||
		!strings.Contains(strings.ToUpper(out), strings.ToUpper(strings.ReplaceAll(issued.Serial, ":", ""))) {
		t.Fatalf("openssl does not read the serial from the CRL: %s", out)
	}
	revokedOCSP := fetchServedBytes(t, ocspURL, "application/ocsp-request", ocspRequest)
	if status, err := crypto.ParseOCSPResponse(revokedOCSP, rootDER); err != nil || status.Status != crypto.OCSPRevoked {
		t.Fatalf("OCSP after revocation = %+v %v; want revoked", status, err)
	}
	ocspPath := write("revoked.ocsp", revokedOCSP)
	if out := runServedOpenSSL(t, ossl, "ocsp", "-respin", ocspPath, "-issuer", rootPEM, "-CAfile", rootPEM, "-no_nonce", "-resp_text"); !strings.Contains(out, "Response verify OK") || !strings.Contains(out, "revoked") {
		t.Fatalf("openssl ocsp: %s", out)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/ca/authorities/"+root.ID+"/signed-intermediates", operator, "", nil)
	list = api.CASignedIntermediateList{}
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil || len(list.Items) != 1 || list.Items[0].Status != "revoked" ||
		list.Items[0].RevocationReason != "caCompromise" || list.Items[0].RevokedAt == nil {
		t.Fatalf("list after revocation = %d %s", code, body)
	}
}
