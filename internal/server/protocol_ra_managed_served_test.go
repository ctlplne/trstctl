// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/asn1"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
)

// When the default profile binds a managed CA, the SCEP and CMP registration
// certificates come from it at the next check, a client that trusts only the
// root can check a CMP reply and a SCEP bundle, and the inventory lists them
// under that CA.
func TestServedProtocolRAMovesToTheManagedCAOfTheDefaultProfile(t *testing.T) {
	cmpClient, cmpKey, cmpCSR := newSCEPClient(t, "client.devices.example.test")
	h := newOperatingServedHarness(t, config.Protocols{
		SCEP: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
		CMP:  config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}, CMPClientTrustAnchorFile: writeCMPAnchorPEM(t, cmpClient),
	}, func(d *Deps) { d.DefaultProfile = "managed-ra" })
	root, inter := newEnrollmentHierarchy(t, h)
	rootDER, interDER := caCertDER(t, []byte(root.CertificatePEM)), caCertDER(t, []byte(inter.CertificatePEM))
	platformDER := caCertDER(t, h.caPEM)
	admin := seedScopedToken(t, h.store, h.tenant, "profiles:read", "profiles:write", "issuers:read", "issuers:write")
	code, _ := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", admin, map[string]any{
		"name": "managed-ra", "spec": map[string]any{"allowed_protocols": []string{"scep", "cmp"}, "managed_ca_id": inter.ID,
			"max_validity": "8h", "allowed_dns_suffixes": []string{"devices.example.test"}, "allowed_ekus": []string{"serverAuth"}},
	})
	if code != http.StatusCreated {
		t.Fatalf("profile status = %d", code)
	}
	before := h.srv.protoRA.Identity()
	if err := crypto.VerifyLeafSignedByCA(before.CMPSignCertDER, platformDER); err != nil {
		t.Fatalf("before the profile bound a CA, the platform CA signs: %v", err)
	}
	after, err := h.srv.protoRA.ensure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if after.CMPHandle != before.CMPHandle || after.SCEPHandle != before.SCEPHandle {
		t.Fatal("the signer keys changed; only their issuer should")
	}
	for name, der := range map[string][]byte{"CMP signing": after.CMPSignCertDER, "SCEP signing": after.SCEPSignCertDER, "SCEP encryption": after.EncCertDER} {
		if err := crypto.VerifyLeafSignedByCA(der, interDER); err != nil {
			t.Fatalf("%s certificate is not from the managed CA: %v", name, err)
		}
		info, err := certinfo.Inspect(der)
		if err != nil {
			t.Fatal(err)
		}
		row, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
		if err != nil || row.Issuer != "CN=Device issuing intermediate" || row.Source != protocolRASource {
			t.Fatalf("%s inventory row: issuer %q, source %q, %v; want source %s under the managed CA", name, row.Issuer, row.Source, err, protocolRASource)
		}
	}

	// CMP: the reply carries the chain, so the root alone checks it.
	request, err := crypto.BuildCMPRequest(cmpCSR, cmpClient, cmpKey, []byte("managed-ra-cmp"), []byte("nonce-1234567890"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := h.ts.Client().Post(h.ts.URL+"/cmp", "application/pkixcmp", bytes.NewReader(request))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := readAllClose(resp)
	if _, err := crypto.ParseCMPResponse(body); resp.StatusCode != http.StatusOK || err != nil {
		t.Fatalf("CMP enrollment: HTTP %d, %v", resp.StatusCode, err)
	}
	var reply struct {
		Header     asn1.RawValue
		Body       asn1.RawValue
		Protection asn1.BitString  `asn1:"optional,explicit,tag:0"`
		ExtraCerts []asn1.RawValue `asn1:"optional,explicit,tag:1"`
	}
	if _, err := asn1.Unmarshal(body, &reply); err != nil || len(reply.ExtraCerts) < 2 {
		t.Fatalf("the CMP reply lacks the chain after the signing certificate: %v", err)
	}
	chain := make([][]byte, 0, len(reply.ExtraCerts))
	for _, extra := range reply.ExtraCerts {
		chain = append(chain, extra.FullBytes)
	}
	if !bytes.Equal(chain[0], after.CMPSignCertDER) || !bytes.Equal(chain[len(chain)-1], rootDER) {
		t.Fatal("the CMP reply's certificates are not the signing certificate followed by the chain to the root")
	}
	if err := crypto.VerifyCertificateChainLinks(chain, time.Now()); err != nil {
		t.Fatalf("the CMP reply's chain does not link: %v", err)
	}

	// SCEP: the bundle carries the registration certificates and the managed chain, not the platform CA.
	res, err := h.ts.Client().Get(h.ts.URL + "/scep?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := readAllClose(res)
	certs, err := crypto.CertsFromPKCS7(bundle)
	if err != nil {
		t.Fatal(err)
	}
	has := func(want []byte) bool {
		for _, der := range certs {
			if bytes.Equal(der, want) {
				return true
			}
		}
		return false
	}
	if !has(after.EncCertDER) || !has(after.SCEPSignCertDER) || !has(interDER) || !has(rootDER) || has(platformDER) || len(certs) != 4 {
		t.Fatalf("GetCACert returned %d certificates; want the two registration certificates and the managed chain only", len(certs))
	}

	// The response key leaked: the operator revokes its certificate like any other. The managed CA
	// that signed it lists it, and the next check brings new keys under the same CA.
	info, err := certinfo.Inspect(after.CMPSignCertDER)
	if err != nil {
		t.Fatal(err)
	}
	row, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, info.SHA256Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	revoker := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:revoke", "identities:write")
	code, answer := secretsReq(t, h, http.MethodPost, "/api/v1/certificates/bulk-revoke", revoker, map[string]any{"certificate_ids": []string{row.ID}, "reason": "keyCompromise"})
	var outcome orchestrator.BulkRevokeResult
	if err := json.Unmarshal(answer, &outcome); err != nil || code != http.StatusOK || outcome.TotalRevoked != 1 || outcome.TotalFailed != 0 {
		t.Fatalf("revoking the response-signing certificate: HTTP %d, %s", code, answer)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	resp, err = h.ts.Client().Get(h.ts.URL + "/crl/" + h.tenant + "/authorities/" + inter.ID)
	if err != nil {
		t.Fatal(err)
	}
	list, _ := readAllClose(resp)
	if crl, err := crypto.ParseCRL(list, interDER); err != nil || !protoContains(crl.RevokedSerials, info.SerialNumber) {
		t.Fatalf("the managed CA's list lacks the revoked certificate: %v", err)
	}
	replaced, err := h.srv.protoRA.ensure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if replaced.CMPHandle == after.CMPHandle || crypto.VerifyLeafSignedByCA(replaced.CMPSignCertDER, interDER) != nil {
		t.Fatal("the revocation did not bring new keys under the managed CA")
	}

	// The CA itself is revoked: what it signed vouches for nothing, so the platform CA takes over.
	if err := h.store.WithTenant(t.Context(), h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(t.Context(), `UPDATE ca_authorities SET status = 'revoked' WHERE tenant_id = $1 AND id = $2`, h.tenant, inter.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	left, err := h.srv.protoRA.ensure(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.VerifyLeafSignedByCA(left.CMPSignCertDER, platformDER); err != nil {
		t.Fatalf("the response certificate is still from the revoked CA: %v", err)
	}
	if _, cmp := h.srv.protoRA.Status(); cmp.Fallback != protocolRAFallbackUnavailable {
		t.Fatalf("the status gives the reason %q, want %q", cmp.Fallback, protocolRAFallbackUnavailable)
	}
}
