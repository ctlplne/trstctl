// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/assurance"
	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// An issuance approval belongs to the certificate that consumed it. A closed
// approval alone cannot establish that any listener received the certificate.
func TestApplicationJoinsOnlySignedEvidenceForTheReviewedCertificate(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	marshal := func(v any) []byte { t.Helper(); data, e := json.Marshal(v); must(e); return data }
	write := func(name string, raw []byte) string {
		t.Helper()
		must(root.WriteFile(name, raw, 0600))
		return filepath.Join(dir, name)
	}
	key, err := jose.GenerateRSASigningKey("test-audit")
	must(err)
	pin, err := key.PublicJWKS()
	must(err)
	pinned := write("pin.json", pin)
	tpl, err := jose.JSFTemplateFromJWKS(pin)
	must(err)
	now := time.Now().UTC().Add(-time.Minute)
	fp := strings.Repeat("d", 64)
	svc := cbom.CatalogService{Service: "commerce", Environment: "prod", OwnerID: "team", Certificates: []cbom.CatalogCertificate{{IdentityID: "app", Fingerprint: fp, Direction: "replace"}}}
	cat := cbom.ApplicationCatalog{Version: 1, TenantID: "tenant", ApplicationID: "payments", Source: "registry", Revision: "v3", ObservedAt: now.Add(-time.Hour), ValidUntil: now.Add(time.Hour), Complete: true, Services: []cbom.CatalogService{svc}}
	original := write("approved.json", marshal(cat))
	scope := cbom.ReviewedScope{Catalog: cat, Review: store.ApplicationCatalogReview{ReviewID: "active", Reviewer: "operator", ReviewedAt: cat.ObservedAt, CatalogSHA256: "sha256:" + crypto.SHA256Hex(marshal(cat))}}
	capture := func(name string, at time.Time) string {
		current := &cbom.LeafEvidence{ID: "cert-a", Fingerprint: fp, Status: "active", Evidence: "verified_leaf"}
		readings := []cbom.ApplicationReading{{Version: 1, GeneratedAt: at, TenantID: cat.TenantID, IdentityID: "app", Current: current, Owner: &cbom.ReadingOwner{ID: "team", Application: cat.ApplicationID, Service: "commerce", Environment: "prod"}}}
		comparison, e := cbom.CompareInventory(at, cat, readings)
		must(e)
		proof := cbom.ApplicationProof{Version: 1, AsOf: at, Selected: scope, ActiveReviewID: "active", Changes: cbom.CatalogChanges(cbom.ApplicationCatalog{}, cat), Readings: readings, Comparison: comparison, Limits: cat.EvidenceLimits()}
		doc, e := cbom.NewApplicationBill(cat.TenantID).CoverageDocument(cbom.CycloneDXMeta{SerialUUID: "3f2f1c1e-7c1a-5b7e-9a1d-3e2c1b0a9f8e", GeneratedAt: at}, proof)
		must(e)
		doc.Signature = &cbom.CycloneDXSignature{Algorithm: tpl.Algorithm, KeyID: tpl.KeyID, PublicKey: &cbom.CycloneDXSignatureKey{Kty: tpl.PublicKey.Kty, N: tpl.PublicKey.N, E: tpl.PublicKey.E}}
		doc.Signature.Value, e = key.SignArtifact(jose.ArtifactCBOMCycloneDXJSF, marshal(doc))
		must(e)
		token, e := key.SignArtifact(jose.ArtifactCBOMCycloneDX, marshal(doc))
		must(e)
		return write(name, marshal(map[string]any{"bom": doc, "signed_bom": token}))
	}
	prior := capture("before.json", now.Add(-time.Second))
	current := capture("after.json", now)
	file := func(name string, r assurance.Record) string {
		t.Helper()
		signed, e := assurance.Sign(key, r)
		must(e)
		return write(name, marshal(signed))
	}
	rec := assurance.Record{Format: assurance.Format, TenantID: "tenant", GeneratedAt: now,
		Credential: assurance.Credential{CertificateID: "cert-a", Fingerprint: fp, IdentityIDs: []string{"app"}},
		Issuance:   assurance.Issuance{IssuedByTrstctl: true, CA: "external", ExternalCAID: "issuer-1", Approval: &assurance.Approval{RequestID: "decision-used", IntentDigest: "bound", RequiredApprovals: 2}}}
	valid := file("assurance.json", rec)
	check := func(want int, args ...string) []byte {
		t.Helper()
		var out, stderr bytes.Buffer
		cmd := append([]string{"cbom", "verify-application", "--catalog", original, "--audit-jwks", pinned}, args...)
		code := Run(t.Context(), cmd, Env{}, strings.NewReader(""), &out, &stderr)
		if code != want || (code == 1 && out.Len() != 0) {
			t.Fatalf("status %d, expected %d: %s", code, want, stderr.String())
		}
		return out.Bytes()
	}
	unchecked := check(3, "--export", current)
	var unlinked struct {
		IDs []string `json:"identities_without_certificate_records"`
	}
	must(json.Unmarshal(unchecked, &unlinked))
	if len(unlinked.IDs) != 1 || unlinked.IDs[0] != "app" {
		t.Fatal("missing certificate history was not reported")
	}
	if bytes.Contains(unchecked, []byte("decision-used")) {
		t.Fatal("invented an approval")
	}
	without := filepath.Join(dir, "without-records.zip")
	check(3, "--export", current, "--before-export", prior, "--bundle-out", without)
	check(1, "--bundle", without, "--require-assurance")
	archive := filepath.Join(dir, "audit.zip")
	verified := check(3, "--export", current, "--before-export", prior, "--assurance-file", valid, "--require-assurance", "--bundle-out", archive)
	for _, body := range [][]byte{verified, check(3, "--bundle", archive, "--require-assurance")} {
		var result map[string]any
		must(json.Unmarshal(body, &result))
		for _, sample := range []map[string]any{result, result["before"].(map[string]any)} {
			if _, ok := sample["identities_without_certificate_records"]; ok {
				t.Fatal("reported a missing certificate history for a verified record")
			}
			list := sample["certificate_records"].([]any)
			if len(list) != 1 {
				t.Fatal("lost linked record")
			}
			entry := list[0].(map[string]any)
			if entry["identity_id"] != "app" || entry["certificate_id"] != "cert-a" || entry["external_ca_id"] != "issuer-1" || entry["approval_id"] != "decision-used" || entry["required_approvals"] != float64(2) || sample["comparison"].(map[string]any)["state"] != "open" {
				t.Fatal("issuance evidence lost or substituted for incomplete rollout")
			}
		}
	}
	// A single replacement with its issuance approval proves neither
	// rollback history nor a business decision covering deployment.
	check(1, "--export", current, "--assurance-file", valid, "--require-recovery-history")
	check(1, "--export", current, "--assurance-file", valid, "--require-tickets")
	check(1, "--export", current, "--require-assurance")
	check(1, "--export", current, "--assurance-file", valid, "--assurance-file", valid)
	for _, bad := range []func(*assurance.Record){
		func(r *assurance.Record) { r.TenantID = "elsewhere" },
		func(r *assurance.Record) { r.Credential.CertificateID = "another-certificate" },
		func(r *assurance.Record) { r.Credential.Fingerprint = strings.Repeat("f", 64) },
		func(r *assurance.Record) { r.Credential.IdentityIDs = []string{"unrelated"} },
		func(r *assurance.Record) { r.GeneratedAt = time.Now().Add(time.Hour) },
	} {
		other := rec
		bad(&other)
		check(1, "--export", current, "--assurance-file", file("other.json", other))
	}
	signed, err := assurance.Sign(key, rec)
	must(err)
	signed.SignedRecord += "x"
	check(1, "--export", current, "--assurance-file", write("changed.json", marshal(signed)))
}
