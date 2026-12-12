// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// The auditor acquires the verification keys separately from the export.
// Validate both signatures and compare the signed facts to independent TLS
// observations from this deployment, including days when it is incomplete.
func verifyApplicationBill(t *testing.T, h *servedHarness, tok, id string, expected cbom.ApplicationVerification, before, after string) []byte {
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
		return raw
	}
	t.Fatal("missing application evidence")
	return nil
}

// The independent inventory comes from target registration and the approved
// change. Never infer the expected listeners from what the export contains.
func orderCatalog(tenant, owner, id, review string, refs []store.BackendRevision) cbom.ApplicationCatalog {
	now := time.Now().UTC()
	cert := cbom.CatalogCertificate{IdentityID: id, ReviewID: review, Direction: "replace"}
	for _, ref := range refs {
		cert.Targets = append(cert.Targets, cbom.CatalogTarget{TargetID: ref.TargetID, Revision: ref.Revision})
	}
	return cbom.ApplicationCatalog{Version: 1, TenantID: tenant, ApplicationID: "commerce", Source: "inventory", Revision: "change-1",
		Complete: true, ObservedAt: now, ValidUntil: now.Add(time.Hour),
		Services: []cbom.CatalogService{{Service: "orders", Environment: "production", OwnerID: owner, Certificates: []cbom.CatalogCertificate{cert}}}}
}

func checkOfflineApplication(t *testing.T, catalog cbom.ApplicationCatalog, pinned, snapshot []byte, count int, state string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	change, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := cli.Run(context.Background(), []string{"cbom", "compare-application",
		"--catalog", write("catalog.json", change), "--audit-jwks", write("pin.json", pinned), "--export", write("orders.json", snapshot)},
		cli.Env{}, bytes.NewReader(nil), &stdout, &stderr)
	var result cbom.CatalogComparison
	want := 0
	if state == "open" {
		want = 3
	}
	if code != want || json.Unmarshal(stdout.Bytes(), &result) != nil || result.State != state || len(result.Services) != 1 ||
		result.Services[0].VerifiedTargets != count || result.Services[0].ExpectedTargets != 3 {
		t.Fatalf("offline comparison: want %d/3 %s, exit %d: %s %s", count, state, code, stdout.String(), stderr.String())
	}
	t.Logf("offline comparison %d/3 %s, CLI exit %d", count, state, code)
}
