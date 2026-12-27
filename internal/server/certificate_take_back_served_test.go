// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenantnames"
)

// signUnrecorded is a certificate that a CA signed and the inventory does not know: what
// is left, after a restore, of one that was issued after the backup.
func signUnrecorded(t *testing.T, caDER []byte, signer crypto.DigestSigner, profile crypto.LeafProfile, name string) ([]byte, certinfo.Info) {
	t.Helper()
	profile.EnforceBoundSubject = false
	der, err := crypto.SignLeafFromCSRWithProfile(caDER, signer, buildServedCSR(t, name), time.Hour, profile)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	return der, info
}

// signedExportRecording is a signed audit export of tenant whose one record says that the
// certificate was recorded with the given provenance.
func signedExportRecording(t *testing.T, key *jose.SigningKey, tenant string, der []byte, recorded projections.CertificateRecorded) string {
	t.Helper()
	recorded.CertificatePEM = certPEM(der)
	recorded.CertificateDER = der
	data, err := json.Marshal(recorded)
	if err != nil {
		t.Fatal(err)
	}
	records := []audit.Record{{Sequence: 1, ID: "a-record", Type: projections.EventCertificateRecorded, TenantID: tenant, Time: time.Now().UTC(), Data: data}}
	bundle := audit.Bundle{TenantID: tenant, Query: audit.Query{TenantID: tenant}, Records: records, Count: 1, ChainHead: auditchain.Seal(records)}
	payload, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := key.SignArtifact(jose.ArtifactAuditExport, payload)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := json.Marshal(map[string]any{"schema_version": 1, "format": "jws", "bundle": signed})
	if err != nil {
		t.Fatal(err)
	}
	return string(saved)
}

func takeBack(t *testing.T, h *servedHarness, tenant, token, key string, req api.CertificateTakeBackRequest) (int, api.CertificateTakeBackResult, string) {
	t.Helper()
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates/take-back", token, key, req)
	var out api.CertificateTakeBackResult
	if status == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
	}
	return status, out, string(body)
}

func wantTakeBack(t *testing.T, what string, status int, out api.CertificateTakeBackResult, body, outcome, proof string) string {
	t.Helper()
	if status != http.StatusOK || len(out.Items) != 1 || out.Items[0].Outcome != outcome || out.Items[0].Proof != proof {
		t.Fatalf("%s = %d %s; want %s by %q", what, status, body, outcome, proof)
	}
	return out.Items[0].CertificateID
}

func revokeTakenBack(t *testing.T, h *servedHarness, token, certificateID, key string) {
	t.Helper()
	status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates/bulk-revoke", token, key,
		map[string]any{"certificate_ids": []string{certificateID}, "reason": "keyCompromise"})
	var out struct {
		Items []struct{ Status, Error string } `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &out) != nil || len(out.Items) != 1 || out.Items[0].Status != "revoked" {
		t.Fatalf("revoke a certificate taken back = %d %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A certificate of the built-in CA that the installation lost can be checked and revoked
// again from the certificate alone, once; another CA's cannot be taken for ours.
func TestServedACertificateLostByARestoreCanBeRevokedAgain(t *testing.T) {
	auditKey := testAuditSigningKey(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.AuditSigningKey = auditKey })
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "certs:issue", "certs:revoke", "identities:write")
	der, info := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "lost.example.test")
	caDER := caCertDER(t, h.caPEM)

	status, out, body := takeBack(t, h, h.tenant, token, "take-back-1", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(der))})
	id := wantTakeBack(t, "take back", status, out, body, api.TakenBack, "only_organization")
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertPublicCertificateOCSPFor(t, h, caDER, info.SerialNumber, "good")
	status, out, body = takeBack(t, h, h.tenant, token, "take-back-2", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(der))})
	if again := wantTakeBack(t, "a second run", status, out, body, api.TakeBackAlreadyKnown, ""); again != id {
		t.Fatalf("the second run names row %s, the first %s", again, id)
	}

	revokeTakenBack(t, h, token, id, "revoke-taken-back")
	assertPublicCertificateOCSPFor(t, h, caDER, info.SerialNumber, "revoked")
	status2, crlDER := secretsReq(t, h, http.MethodGet, "/crl/"+h.tenant+".crl", "", nil)
	crl, err := crypto.ParseCRL(crlDER, caDER)
	if status2 != http.StatusOK || err != nil {
		t.Fatalf("list = %d %v", status2, err)
	}
	if !crlNames(crl, info.SerialNumber) {
		t.Fatalf("the list does not name %s", info.SerialNumber)
	}

	// An imported copy of a lost certificate is made a certificate of this CA.
	copyDER, copyInfo := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "copied.example.test")
	code, imported := doBearer(t, h.ts, http.MethodPost, "/api/v1/certificates", token, "import-copy",
		map[string]any{"pem": string(certPEM(copyDER))})
	var row struct{ ID string }
	if code != http.StatusCreated || json.Unmarshal(imported, &row) != nil {
		t.Fatalf("import = %d %s", code, imported)
	}
	status, out, body = takeBack(t, h, h.tenant, token, "take-back-copy", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(copyDER))})
	if got := wantTakeBack(t, "take back an imported copy", status, out, body, api.TakenBack, "only_organization"); got != row.ID {
		t.Fatalf("the imported row %s became %s", row.ID, got)
	}
	revokeTakenBack(t, h, token, row.ID, "revoke-copy")
	assertPublicCertificateOCSPFor(t, h, caDER, copyInfo.SerialNumber, "revoked")

	// Not ours, and not a certificate.
	otherKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherKey.Destroy)
	otherCA, err := crypto.SelfSignedCACert(otherKey, "Somebody else's CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := signUnrecorded(t, otherCA, otherKey, crypto.LeafProfile{}, "elsewhere.example.test")
	status, out, body = takeBack(t, h, h.tenant, token, "take-back-foreign", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(foreign))})
	wantTakeBack(t, "another CA's certificate", status, out, body, api.TakeBackRefused, "")
	status, _, body = takeBack(t, h, h.tenant, token, "take-back-key", api.CertificateTakeBackRequest{
		CertificatesPEM: string(pem.EncodeToMemory(&pem.Block{Type: "NOT A CERTIFICATE", Bytes: []byte("x")}))})
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("something else than a certificate = %d %s", status, body)
	}
}

// Two organizations share the built-in CA. One may take back only what is its own: a
// signed export that records the issuance proves it, or names that the operator assigned.
func TestServedOnlyItsOwnerTakesACertificateOfTheSharedCABack(t *testing.T) {
	const other = "22222222-2222-2222-2222-222222222222"
	auditKey := testAuditSigningKey(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.AuditSigningKey = auditKey
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"corp.example.test"}, other: {"sub.example.test"}}
	})
	registerServedTenantID(t, h, other, "Subsidiary")
	corp := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	sub := seedScopedToken(t, h.store, other, "certs:read", "certs:write")
	der, _ := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "app.corp.example.test")
	pemOnly := api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(der))}
	export := func(tenant string, recorded projections.CertificateRecorded) api.CertificateTakeBackRequest {
		return api.CertificateTakeBackRequest{AuditExports: []string{signedExportRecording(t, auditKey, tenant, der, recorded)}}
	}

	status, out, body := takeBack(t, h, other, sub, "sub-pem", pemOnly)
	wantTakeBack(t, "another organization's names", status, out, body, api.TakeBackRefused, "")
	// The other organization scanned the certificate: its export shows it, and proves nothing.
	status, out, body = takeBack(t, h, other, sub, "sub-seen",
		export(other, projections.CertificateRecorded{Source: "discovery:network", ObservationOnly: true}))
	wantTakeBack(t, "an export that only saw it", status, out, body, api.TakeBackRefused, "")
	// Nor does the first organization's export prove anything for the second.
	status, _, body = takeBack(t, h, other, sub, "sub-borrowed", export(h.tenant, projections.CertificateRecorded{Source: "issued"}))
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("another organization's export = %d %s", status, body)
	}
	forged := export(h.tenant, projections.CertificateRecorded{Source: "issued"})
	forged.AuditExports[0] = signedExportRecording(t, testAuditSigningKey(t), h.tenant, der, projections.CertificateRecorded{Source: "issued"})
	if status, _, body = takeBack(t, h, h.tenant, corp, "corp-forged", forged); status != http.StatusUnprocessableEntity {
		t.Fatalf("an export signed by another key = %d %s", status, body)
	}

	status, out, body = takeBack(t, h, h.tenant, corp, "corp-pem", pemOnly)
	wantTakeBack(t, "its own names", status, out, body, api.TakenBack, "dns_names")

	// A name outside the assigned ones, as before the operator changed them: the export proves it.
	old, _ := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "legacy.example.test")
	der = old // export() records this one now
	status, out, body = takeBack(t, h, h.tenant, corp, "corp-old-pem", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(old))})
	wantTakeBack(t, "a name no longer assigned", status, out, body, api.TakeBackRefused, "")
	status, out, body = takeBack(t, h, h.tenant, corp, "corp-old-export", export(h.tenant, projections.CertificateRecorded{Source: "issued"}))
	wantTakeBack(t, "the export of the issuance", status, out, body, api.TakenBack, "audit_export")
}

func crlNames(crl crypto.CRLInfo, serial string) bool {
	return slices.Contains(crl.RevokedSerials, serial)
}

// A lost certificate of a private CA comes back to that CA; a number of which no
// certificate is left can be revoked at it, and only there.
func TestServedALostCertificateAndASerialOfAPrivateCA(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write", "certs:issue", "certs:revoke", "identities:write", "issuers:write", "issuers:read")
	custodians := []string{
		seedServedAPIToken(t, ctx, h.store, h.tenant, "takeback-one", []string{"issuers:write", "issuers:read", "certs:issue"}),
		seedServedAPIToken(t, ctx, h.store, h.tenant, "takeback-two", []string{"issuers:write", "issuers:read", "certs:issue"}),
	}
	spec := map[string]any{"common_name": "takeback root", "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{"example.test"}, "extended_key_usages": []string{"serverAuth"}, "signature_algorithm": "ecdsa-p256"}
	ceremony := createCACeremony(t, h, token, "create_root", "", spec, 2, "takeback-ceremony")
	approveCACeremony(t, h, custodians[0], ceremony.ID, 1, "takeback-first")
	approveCACeremony(t, h, custodians[1], ceremony.ID, 2, "takeback-second")
	root := createRootCA(t, h, token, ceremony.ID, spec, "takeback-create")
	authority, err := h.store.GetCAAuthority(ctx, h.tenant, root.ID)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := h.srv.caHierarchy.signerForAuthority(ctx, authority)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := firstCertDER(authority.CertificatePEM)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := h.srv.caHierarchy.leafProfileForAuthority(h.tenant, authority, h.srv.caHierarchy.leafProfile)
	if err != nil {
		t.Fatal(err)
	}
	profile.ClampTTLToIssuer = true
	der, info := signUnrecorded(t, caDER, signer, profile, "lost.example.test")

	status, out, body := takeBack(t, h, h.tenant, token, "takeback-managed", api.CertificateTakeBackRequest{CertificatesPEM: string(certPEM(der))})
	id := wantTakeBack(t, "take back", status, out, body, api.TakenBack, "ca_of_organization")
	revokeTakenBack(t, h, token, id, "takeback-managed-revoke")
	issued, found, err := h.store.LookupIssuedCert(ctx, h.tenant, root.ID, info.SerialNumber)
	if err != nil || !found || !issued.Revoked() {
		t.Fatalf("the CA's record = %+v %v %v", issued, found, err)
	}

	revoke := func(ca, key, serial, confirm string) (int, string) {
		status, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+ca+"/serial-revocations", token, key,
			map[string]any{"serial": serial, "confirm_serial": confirm, "reason": "keyCompromise"})
		return status, string(body)
	}
	if status, body := revoke(root.ID, "serial-typo", "0a:1b", "0a1c"); status != http.StatusBadRequest {
		t.Fatalf("unconfirmed serial: %d %s", status, body)
	}
	if status, body := revoke(IssuingCAID(), "serial-shared", "0a1b", "0a1b"); status != http.StatusUnprocessableEntity && status != http.StatusNotFound {
		t.Fatalf("the shared CA: %d %s", status, body)
	}
	if status, body := revoke(root.ID, "serial-held", info.SerialNumber, info.SerialNumber); status != http.StatusUnprocessableEntity {
		t.Fatalf("a certificate that the inventory holds: %d %s", status, body)
	}
	if status, body := revoke(root.ID, "serial-gone", "0A:1B:2C", "a1b2c"); status != http.StatusOK {
		t.Fatalf("serial revocation: %d %s", status, body)
	}
	// The private CA answers at its own address.
	request, err := crypto.BuildOCSPRequestForSerial(caDER, "a1b2c")
	if err != nil {
		t.Fatal(err)
	}
	response, err := h.ts.Client().Post(h.ts.URL+"/ocsp/"+h.tenant+"/authorities/"+root.ID, "application/ocsp-request", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	answerDER, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("OCSP = %d %v", response.StatusCode, err)
	}
	if answer, err := crypto.ParseOCSPResponse(answerDER, caDER); err != nil || answer.Status != "revoked" {
		t.Fatalf("OCSP = %+v %v, want revoked", answer, err)
	}
}
