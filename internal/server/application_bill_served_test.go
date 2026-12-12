// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"reflect"
	"testing"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// The auditor acquires the verification keys separately from the export.
// Validate both signatures and compare the signed facts to independent TLS
// observations from this deployment, including days when it is incomplete.
func verifyApplicationBill(t *testing.T, h *servedHarness, tok, id string, expected cbom.ApplicationVerification, before, after string) {
	t.Helper()
	path := "/api/v1/identities/" + id + "/application/cbom"
	code, keysJSON := secretsReq(t, h, http.MethodGet, "/api/v1/audit/verification-keys", tok, nil)
	if code != http.StatusOK {
		t.Fatalf("verification key HTTP %d", code)
	}
	keys, err := jose.ParseJWKSet(keysJSON)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := secretsReq(t, h, http.MethodGet, path, tok, nil)
	var exported struct {
		BOM       json.RawMessage `json:"bom"`
		SignedBOM string          `json:"signed_bom"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &exported) != nil || len(exported.BOM) == 0 {
		t.Fatalf("application bill HTTP %d", code)
	}
	payload, err := keys.VerifyArtifact(exported.SignedBOM, jose.ArtifactCBOMCycloneDX)
	if err != nil {
		t.Fatal(err)
	}
	var signed, carried any
	if json.Unmarshal(payload, &signed) != nil || json.Unmarshal(exported.BOM, &carried) != nil || !reflect.DeepEqual(signed, carried) {
		t.Fatal("signature did not cover the carried bill")
	}
	if _, err := keys.VerifyJSF(exported.BOM); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(payload, []byte("secret://")) || bytes.Contains(payload, []byte("PRIVATE KEY")) {
		t.Fatal("unexpected deployment material in application bill")
	}
	var bill cbom.CycloneDXBOM
	if err := json.Unmarshal(payload, &bill); err != nil {
		t.Fatal(err)
	}
	if len(bill.Components) != 4 {
		t.Fatalf("%d components, expected exactly two certificates and two certificate keys", len(bill.Components))
	}
	for _, p := range bill.Metadata.Properties {
		if p.Name != cbom.ApplicationEvidenceProperty {
			continue
		}
		var record struct {
			Version    int    `json:"version"`
			IdentityID string `json:"identity_id"`
			Owner      struct {
				Name string `json:"name"`
			} `json:"owner"`
			Current      cbom.LeafEvidence            `json:"current"`
			Predecessor  cbom.LeafEvidence            `json:"predecessor"`
			Verification cbom.ApplicationVerification `json:"backend_verification"`
		}
		if err := json.Unmarshal([]byte(p.Value), &record); err != nil {
			t.Fatal(err)
		}
		if record.Version != 1 || record.IdentityID != id || record.Owner.Name != "Orders" ||
			record.Current.Fingerprint != after || record.Predecessor.Fingerprint != before ||
			record.Current.Assessment == nil || record.Predecessor.Assessment == nil {
			t.Fatal("incorrect identity, owner, or certificate evidence")
		}
		actual := record.Verification
		if actual.Verified != expected.Verified || actual.Expected != 3 || actual.State != expected.State || actual.Direction != expected.Direction || actual.Fingerprint != expected.Fingerprint || actual.ReviewID != expected.ReviewID || !reflect.DeepEqual(actual.Backends, expected.Backends) {
			t.Fatalf("signed rollout differs from live view: %d/%d %s", actual.Verified, actual.Expected, actual.State)
		}
		changed := bytes.Replace(exported.BOM, []byte(expected.ReviewID), []byte("another-review"), 1)
		if _, err := keys.VerifyJSF(changed); err == nil {
			t.Fatal("changed membership still verified")
		}
		return
	}
	t.Fatal("missing application evidence")
}
