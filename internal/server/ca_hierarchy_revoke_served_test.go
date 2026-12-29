// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

type servedCARevocation struct {
	Authority struct {
		ID               string `json:"id"`
		Status           string `json:"status"`
		Serial           string `json:"serial"`
		SignerHandle     string `json:"signer_handle"`
		RevokedAt        string `json:"revoked_at"`
		RevocationReason string `json:"revocation_reason"`
	} `json:"authority"`
	Reason             string   `json:"reason"`
	RevokedAt          string   `json:"revoked_at"`
	SignerRevoked      bool     `json:"signer_revoked"`
	ParentID           *string  `json:"parent_id"`
	RevokedOnParentCRL bool     `json:"revoked_on_parent_crl"`
	CeremonyID         string   `json:"ceremony_id"`
	FollowUp           []string `json:"follow_up"`
}

func startCARevokeCeremony(t *testing.T, h *servedHarness, token, authorityID, reason, idem string) servedCACeremony {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", token, idem, map[string]any{
		"operation": "revoke_ca", "authority_id": authorityID, "reason": reason, "threshold": 1,
	})
	if code != http.StatusCreated {
		t.Fatalf("start revoke_ca ceremony = %d body=%s; want 201", code, raw)
	}
	var got servedCACeremony
	if err := json.Unmarshal(raw, &got); err != nil || got.ID == "" || got.Status != "pending" {
		t.Fatalf("decode revoke_ca ceremony: %v got=%+v body=%s", err, got, raw)
	}
	return got
}

// A128 through the served binary: two custodians approve a revoke_ca ceremony
// bound to one authority and reason; executing it revokes the key in the
// isolated signer (the signer's own readback says so and a signature is
// refused), the authority stops issuing, the event log records it once, a
// replay of the log reproduces it, and the authority's certificate is revoked
// on its managed parent's published CRL.
func TestServedCAAuthorityRevokeStopsIssuanceAndRevokesItAtItsParent(t *testing.T) {
	requireUnstagedServedAdmission(t, "ends by hand-resetting the authority row and replaying the log into it; under staged admission the event's applied receipt makes that replay a recognized no-op, so the rebuild being asserted needs the unstaged window")
	ctx := context.Background()
	h := newOperatingServedHarness(t, config.Protocols{})
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-revoke-operator", []string{"issuers:write", "issuers:read", "certs:issue", "identities:write"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-revoke-approver", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "revoke root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"revoke.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "revoke-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "revoke-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "revoke-root-create")
	interSpec := map[string]any{
		"common_name": "revoke issuing intermediate", "ttl_seconds": int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"revoke.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	checkIntermediateStatusPreview(t, h, operator, root.ID, interSpec, "")
	interCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, interSpec, 1, "revoke-inter-ceremony")
	approveCACeremony(t, h, approver, interCeremony.ID, 1, "revoke-inter-approval")
	inter := createIntermediateCA(t, h, operator, interCeremony.ID, root.ID, interSpec, "revoke-inter-create")
	before := issueHierarchyLeaf(t, h, operator, inter.ID, "before.revoke.example.test", "revoke-leaf-before")

	code, preview := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", map[string]any{
		"operation": "revoke_ca", "authority_id": inter.ID, "reason": "key_compromise", "threshold": 1,
	})
	if code != http.StatusOK || !strings.Contains(string(preview), `"operation":"revoke_ca"`) ||
		!strings.Contains(string(preview), inter.ID) || strings.Contains(string(preview), inter.SignerHandle) {
		t.Fatalf("revoke_ca preview = %d body=%s", code, preview)
	}
	if code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "revoke-bad-reason", map[string]any{
		"operation": "revoke_ca", "authority_id": inter.ID, "reason": "because", "threshold": 1,
	}); code != http.StatusUnprocessableEntity {
		t.Fatalf("revoke_ca with a free-text reason = %d body=%s; want 422", code, raw)
	}
	ceremony := startCARevokeCeremony(t, h, operator, inter.ID, "key_compromise", "revoke-inter-revoke-ceremony")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "revoke-inter-revoke-approval")

	if code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/revoke", operator, "revoke-wrong-reason", map[string]any{
		"ceremony_id": ceremony.ID, "reason": "superseded",
	}); code != http.StatusConflict {
		t.Fatalf("revoke with a reason the ceremony did not approve = %d body=%s; want 409", code, raw)
	}
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/revoke", operator, "revoke-inter", map[string]any{
		"ceremony_id": ceremony.ID, "reason": "key_compromise",
	})
	if code != http.StatusOK {
		t.Fatalf("revoke intermediate = %d body=%s; want 200", code, raw)
	}
	var revoked servedCARevocation
	if err := json.Unmarshal(raw, &revoked); err != nil {
		t.Fatalf("decode revocation: %v body=%s", err, raw)
	}
	if revoked.Authority.Status != "revoked" || revoked.Authority.RevocationReason != "key_compromise" || revoked.Authority.RevokedAt == "" ||
		!revoked.SignerRevoked || !revoked.RevokedOnParentCRL || revoked.ParentID == nil || *revoked.ParentID != root.ID ||
		revoked.CeremonyID != ceremony.ID || len(revoked.FollowUp) == 0 {
		t.Fatalf("revocation result = %+v", revoked)
	}
	if code, again := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/revoke", operator, "revoke-inter", map[string]any{
		"ceremony_id": ceremony.ID, "reason": "key_compromise",
	}); code != http.StatusOK || string(again) != string(raw) {
		t.Fatalf("idempotent replay = %d body=%s; want the original response", code, again)
	}

	// The signer's own answer, not the control plane's record.
	client := h.signer.Client()
	if isRevoked, err := client.KeyRevoked(ctx, revoked.Authority.SignerHandle); err != nil || !isRevoked {
		t.Fatalf("signer reports the revoked authority's key revoked = %v, %v", isRevoked, err)
	}
	remote, err := client.SignerForHandleWithPurpose(ctx, revoked.Authority.SignerHandle, signing.PurposeCASign)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := remote.SignDigest(make([]byte, 32), crypto.SignOptions{Hash: crypto.SHA256}); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("signature with the revoked key = %v, want FailedPrecondition", err)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/issue", operator, "revoke-leaf-after", map[string]any{
		"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: hierarchyLeafCSR(t, "after.revoke.example.test")})),
		"ttl_seconds": int64((24 * time.Hour).Seconds()),
	}); code != http.StatusConflict {
		t.Fatalf("issue from a revoked authority = %d body=%s; want 409", code, body)
	}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", operator, "revoke-again-ceremony", map[string]any{
		"operation": "revoke_ca", "authority_id": inter.ID, "reason": "superseded", "threshold": 1,
	}); code != http.StatusConflict {
		t.Fatalf("a second revocation ceremony for a revoked authority = %d body=%s; want 409", code, body)
	}
	if n := servedEventCount(t, h, projections.EventCAAuthorityRevoked); n != 1 {
		t.Fatalf("ca.authority.revoked events = %d, want 1", n)
	}
	// A leaf under the revoked authority cannot be revoked on that authority's
	// CRL, which its key no longer signs: the request fails for that leaf
	// instead of queueing a publication that can never succeed.
	beforeInfo, err := certinfo.Inspect(caCertDER(t, []byte(before.CertificatePEM)))
	if err != nil {
		t.Fatal(err)
	}
	beforeCert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, beforeInfo.SHA256Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	outboxBefore := exactRevocationOutboxCount(t, h)
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", operator, "revoke-leaf-under-revoked-ca", map[string]any{
		"certificate_ids": []string{beforeCert.ID}, "reason": "keyCompromise",
	}); code != http.StatusOK || !strings.Contains(string(body), `"total_failed":1`) {
		t.Fatalf("revoking a leaf of a revoked authority = %d body=%s; want one failed item", code, body)
	}
	if after := exactRevocationOutboxCount(t, h); after != outboxBefore {
		t.Fatalf("revocation publications %d → %d; a revoked authority's CRL was queued", outboxBefore, after)
	}

	// The child can no longer publish. Its creation and leaf jobs must
	// already be cancelled before any worker runs. The parent still can.
	checkPublications := func(issuerID string, cancelled, pending, delivered int) {
		t.Helper()
		var stopped, waiting, done, total int
		err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT
                count(*) FILTER (WHERE status='cancelled' AND delivered_at IS NULL AND
                    lease_until IS NULL AND worker_id IS NULL AND last_error='issuer_revoked'),
                count(*) FILTER (WHERE status='pending'),
                count(*) FILTER (WHERE status='delivered' AND delivered_at IS NOT NULL),
                count(*)
                FROM outbox WHERE tenant_id=$1 AND destination=$2
                  AND convert_from(payload, 'UTF8')::jsonb->>'ca_id'=$3`,
				h.tenant, store.CertificateCRLPublicationDestination, issuerID).Scan(&stopped, &waiting, &done, &total)
		})
		if err != nil {
			t.Fatal(err)
		}
		if stopped != cancelled || waiting != pending || done != delivered || total != cancelled+pending+delivered {
			t.Errorf("CRL jobs cancelled/pending/delivered=%d/%d/%d total=%d, want %d/%d/%d", stopped, waiting, done, total, cancelled, pending, delivered)
		}
	}
	checkPublications(inter.ID, 2, 0, 0)
	checkPublications(root.ID, 0, 2, 0)

	// The parent's published CRL now lists the intermediate's certificate.
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatalf("publish the parent's CRL from the durable outbox: %v", err)
	}
	response, err := http.Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + root.ID)
	if err != nil {
		t.Fatal(err)
	}
	crlDER, readErr := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	_ = response.Body.Close()
	if readErr != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("parent CRL = HTTP %d read %v", response.StatusCode, readErr)
	}
	crl, err := crypto.ParseCRL(crlDER, caCertDER(t, []byte(root.CertificatePEM)))
	if err != nil || !serialListed(crl.RevokedSerials, revoked.Authority.Serial) {
		t.Fatalf("parent CRL %+v omits the revoked intermediate serial %s: %v", crl.RevokedSerials, revoked.Authority.Serial, err)
	}

	checkPublications(inter.ID, 2, 0, 0)
	checkPublications(root.ID, 0, 0, 2)

	// Emulate work still in storage on upgrade. This row missed the
	// revocation projection, for example because a worker held it then.
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.EnsureCertificateCRLPublicationTx(ctx, tx, h.tenant, "earlier-publication", inter.ID)
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	checkPublications(inter.ID, 3, 0, 0)
	checkPublications(root.ID, 0, 0, 2)

	// The periodic CRL refresh skips the revoked authority, whose key signs
	// nothing, and keeps refreshing its parent.
	refreshed, err := h.store.ManagedCAAuthoritiesWithIssuedCerts(ctx, h.tenant)
	if err != nil || !protoContains(refreshed, root.ID) || protoContains(refreshed, inter.ID) {
		t.Fatalf("CRL refresh set = %v, %v; want the parent and not the revoked authority", refreshed, err)
	}

	// The read model is a projection of the log: replaying it restores the
	// revocation after the row is reset.
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ca_authorities SET status = 'active', revoked_at = NULL, revocation_reason = NULL WHERE tenant_id = $1 AND id = $2`, h.tenant, inter.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := projections.New(h.store).Project(ctx, h.log); err != nil {
		t.Fatalf("replay the log: %v", err)
	}
	replayed, err := h.store.GetCAAuthority(ctx, h.tenant, inter.ID)
	if err != nil || replayed.Status != "revoked" || replayed.RevocationReason != "key_compromise" || replayed.RevokedAt == nil {
		t.Fatalf("replayed authority = %+v, %v; want revoked again", replayed, err)
	}
	checkPublications(inter.ID, 3, 0, 0)
	checkPublications(root.ID, 0, 0, 2)
}

// A relying party starts with the signed chain, without knowing the tenant
// or the API route. Check both hops using only the addresses in the certificates.
func TestServedCAParentStatusDiscoveredFromSignedChain(t *testing.T) {
	ctx := t.Context()
	front := httptest.NewUnstartedServer(nil)
	origin := "http://" + front.Listener.Addr().String()
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.HierarchyRevocationBaseURL = origin + "/"
		d.LeafProfile.CRLDistributionPoints = []string{"https://platform.example.test/crl"}
		d.LeafProfile.OCSPServers = []string{"https://platform.example.test/ocsp"}
	})
	front.Config.Handler = h.srv.Handler()
	front.Start()
	t.Cleanup(front.Close)
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	operator := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-revoke-operator", []string{"issuers:write", "issuers:read", "certs:issue", "identities:write"})
	approver := seedServedAPIToken(t, ctx, h.store, h.tenant, "ca-revoke-approver", []string{"issuers:write", "issuers:read", "certs:issue"})

	rootSpec := map[string]any{
		"common_name": "revoke root", "max_path_len": 1, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"revoke.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	rootCeremony := createCACeremony(t, h, operator, "create_root", "", rootSpec, 1, "revoke-root-ceremony")
	approveCACeremony(t, h, approver, rootCeremony.ID, 1, "revoke-root-approval")
	root := createRootCA(t, h, operator, rootCeremony.ID, rootSpec, "revoke-root-create")
	// Finish creation first. A worker publishing the parent before it has
	// children must not leave the first child pointing at a missing list.
	drain()
	interSpec := map[string]any{
		"common_name": "revoke issuing intermediate", "ttl_seconds": int64((180 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"revoke.example.test"}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	checkIntermediateStatusPreview(t, h, operator, root.ID, interSpec, origin)
	interCeremony := createCACeremony(t, h, operator, "create_intermediate", root.ID, interSpec, 1, "revoke-inter-ceremony")
	approveCACeremony(t, h, approver, interCeremony.ID, 1, "revoke-inter-approval")
	inter := createIntermediateCA(t, h, operator, interCeremony.ID, root.ID, interSpec, "revoke-inter-create")

	drain()
	rootDER := caCertDER(t, []byte(root.CertificatePEM))
	rootInfo, err := certinfo.Inspect(rootDER)
	if err != nil || len(rootInfo.CRLDistributionPoints) != 0 || len(rootInfo.OCSPServers) != 0 {
		t.Fatalf("self-signed anchor cannot point back to its own status service: %v", err)
	}
	fetch := func(method, address string, request []byte) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(request))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/ocsp-request")
		}
		res, err := front.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
		if closeErr := res.Body.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("read %s: status %d err %v", method, res.StatusCode, err)
		}
		return body
	}
	check := func(pem string, parent servedCAAuthority, revoked bool) {
		t.Helper()
		issuerDER := caCertDER(t, []byte(parent.CertificatePEM))
		info, err := certinfo.Inspect(caCertDER(t, []byte(pem)))
		if err != nil {
			t.Fatal(err)
		}
		suffix := "/" + h.tenant + "/authorities/" + parent.ID
		if !slices.Equal(info.CRLDistributionPoints, []string{origin + "/crl" + suffix}) || !slices.Equal(info.OCSPServers, []string{origin + "/ocsp" + suffix}) {
			t.Fatalf("certificate signed by %s should carry its exact issuer's CRL and OCSP pointers, got %d and %d", parent.CommonName, len(info.CRLDistributionPoints), len(info.OCSPServers))
		}
		list, err := crypto.ParseCRL(fetch(http.MethodGet, info.CRLDistributionPoints[0], nil), issuerDER)
		// A root's complete list has no scope; the lists of the CAs below it name their address.
		scope := info.CRLDistributionPoints
		if crypto.IsSelfSignedCA(issuerDER) {
			scope = nil
		}
		if err != nil || !slices.Equal(list.IssuingDistributionPointURLs, scope) || slices.Contains(list.RevokedSerials, info.SerialNumber) != revoked {
			t.Fatalf("signed list has the wrong scope or standing, expected revoked=%v, err %v", revoked, err)
		}
		request, err := crypto.BuildOCSPRequestForSerial(issuerDER, info.SerialNumber)
		if err != nil {
			t.Fatal(err)
		}
		answer, err := crypto.ParseOCSPResponse(fetch(http.MethodPost, info.OCSPServers[0], request), issuerDER)
		want := crypto.OCSPGood
		if revoked {
			want = crypto.OCSPRevoked
		}
		if err != nil || answer.Serial != info.SerialNumber || answer.Status != want {
			t.Fatalf("OCSP status %v want %v for exact certificate, err %v", answer.Status, want, err)
		}
	}
	parents, err := h.store.ManagedCAAuthoritiesForStatus(ctx, h.tenant)
	if err != nil || !slices.Equal(parents, []string{root.ID}) {
		t.Fatalf("refresh before any leaf should cover the signing parent alone, got %v, err %v", parents, err)
	}
	service, err := h.srv.managedCARevocationService(ctx, h.tenant, root.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	interInfo, err := certinfo.Inspect(caCertDER(t, []byte(inter.CertificatePEM)))
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, interInfo.SerialNumber); err != nil || found {
		t.Fatalf("parent status must not invent a leaf issuance, found=%v err=%v", found, err)
	}
	for _, tc := range []struct{ tenant, issuer, serial string }{
		{h.tenant, root.ID, rootInfo.SerialNumber},
		{h.tenant, inter.ID, interInfo.SerialNumber},
		{"714ab064-cc3c-4590-ac67-91af633c3daf", root.ID, interInfo.SerialNumber},
	} {
		if _, found, err := service.statusSource().LookupIssuedCert(ctx, tc.tenant, tc.issuer, tc.serial); err != nil || found {
			t.Fatalf("unrelated tenant, issuer or serial must stay unknown, found=%v err=%v", found, err)
		}
	}
	check(inter.CertificatePEM, root, false)
	leaf := issueHierarchyLeaf(t, h, operator, inter.ID, "chain.revoke.example.test", "status-leaf")
	drain()
	check(leaf.CertificatePEM, inter, false)
	check(inter.CertificatePEM, root, false)
	ceremony := startCARevokeCeremony(t, h, operator, inter.ID, "key_compromise", "status-intermediate-revoke")
	approveCACeremony(t, h, approver, ceremony.ID, 1, "status-approve-revoke")
	code, _ := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+inter.ID+"/revoke", operator, "status-revoke", map[string]any{"ceremony_id": ceremony.ID, "reason": "key_compromise"})
	if code != http.StatusOK {
		t.Fatalf("revoke intermediate: HTTP %d", code)
	}
	drain()
	check(inter.CertificatePEM, root, true)
}

// The console displays the API's changes, risks and verification steps. The
// operator must learn about missing status addresses before approving a key.
func checkIntermediateStatusPreview(t *testing.T, h *servedHarness, operator, parentID string, spec map[string]any, origin string) {
	t.Helper()
	code, raw := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies/preview", operator, "", map[string]any{
		"operation": "create_intermediate", "parent_id": parentID, "spec": spec, "threshold": 1,
	})
	var preview struct {
		Risks   []string `json:"risks"`
		Changes []string `json:"changes"`
		Verify  []string `json:"verification_steps"`
		Writes  []string `json:"preview_writes"`
		Effects []string `json:"preview_external_effects"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &preview) != nil || len(preview.Writes) != 0 || len(preview.Effects) != 0 {
		t.Fatalf("expected a read-only intermediate preview, HTTP %d", code)
	}
	risks := strings.Join(preview.Risks, " ")
	verify := strings.Join(preview.Verify, " ")
	if origin == "" {
		if !strings.Contains(risks, "CRL") || !strings.Contains(risks, "OCSP") || !strings.Contains(risks, "TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL") || !strings.Contains(risks, "before signing") {
			t.Fatal("issuer preview must explain the missing status links and how to set them before signing")
		}
		return
	}
	urls := strings.Join(preview.Changes, " ")
	suffix := "/" + h.tenant + "/authorities/" + parentID
	if !strings.Contains(urls, origin+"/crl"+suffix) || !strings.Contains(urls, origin+"/ocsp"+suffix) || !strings.Contains(verify, "application network") {
		t.Fatal("issuer preview should identify both status locations and require an independent reachability check")
	}
}

// A threshold that the people who may approve cannot reach is refused when the ceremony is
// asked for, with the number that is possible and who they are.
func TestServedCeremonyRefusesAThresholdNobodyCanReach(t *testing.T) {
	ctx := t.Context()
	h := newOperatingServedHarness(t, config.Protocols{})
	opener := seedServedAPIToken(t, ctx, h.store, h.tenant, "team-lead", []string{"issuers:write", "issuers:read"})
	seedServedAPIToken(t, ctx, h.store, h.tenant, "colleague", []string{"issuers:write"})
	spec := map[string]any{"common_name": "two person root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"team.example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/ceremonies", opener, "two-threshold",
		map[string]any{"operation": "create_root", "threshold": 2, "spec": spec})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), "can never be reached") || !strings.Contains(string(body), "colleague") {
		t.Fatalf("threshold 2 with one other person = %d %s", code, body)
	}
	createCACeremony(t, h, opener, "create_root", "", spec, 1, "one-threshold")
}
