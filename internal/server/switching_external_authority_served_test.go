// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The buyer brings a public certificate from another manager. Inspect the
// receiving provider after each issuance, including two scheduled renewals.
func TestImportedWaveRenewsAtSelectedExternalAuthority(t *testing.T) {
	for _, path := range []string{"fresh cutover", "interrupted cutover", "rollback before enrollment"} {
		t.Run(path, func(t *testing.T) { verifyImportedAuthority(t, path) })
	}
}

func verifyImportedAuthority(t *testing.T, path string) {
	t.Helper()
	const hostname = "orders.import.example.test"
	const arn = "arn:aws:acm:us-east-1:123456789012:certificate/orders-import"
	const authority = "import-digicert"
	target := acmtest.New("test-access", "test-fixture")
	t.Cleanup(target.Close)
	upstream, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	root, err := crypto.NormalizeCertificateDER(upstream.RootPEM())
	if err != nil {
		t.Fatal(err)
	}
	reg := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(target.Client()) })
	reg.Register(acm.New("us-east-1", acm.Credentials{AccessKeyID: "test-access", SecretAccessKey: []byte("test-fixture")}, acm.WithEndpoint(target.URL())))
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.LifecycleRenewBefore = 31 * 24 * time.Hour
		d.ConnectorRegistry = reg
		d.ExternalCAs = []ExternalCA{{ID: authority, Type: "digicert", Name: "Orders CA",
			CA: digicert.New(authority, upstream.URL(), []byte(upstream.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
	})
	token := seedScopedTokenSubject(t, h.store, h.tenant, "import-operator", "*")
	post := func(path, key string, body any) map[string]any {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, path, token, key, body)
		if code != http.StatusCreated && code != http.StatusOK {
			t.Fatalf("%s returned %d: %.600s", path, code, raw)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	original := servedCloudCertPEM(t, hostname)
	imported, err := certinfo.Inspect([]byte(original))
	if err != nil {
		t.Fatal(err)
	}
	export, err := json.Marshal([]map[string]string{{"certificate_pem": original, "owner_email": "platform@example.test", "application": "orders"}})
	if err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"name": "Orders from previous manager", "export": string(export)}
	const imports = "/api/v1/switching/imports"
	req["preview_digest"] = post(imports+"/preview", "", req)["digest"]
	batch := post(imports, "orders-import", req)
	ctx := t.Context()
	applySwitchingImportsPass(t, h, ctx)
	dest := post("/api/v1/connectors/targets", "orders-target", map[string]any{"name": arn, "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": "test-access", "secret_access_key_ref": "secret://connectors/aws-acm/test"}})
	waves := imports + "/" + batch["id"].(string) + "/waves"
	cutover := map[string]any{"name": "Orders cutover", "issuer": map[string]string{"source": "external", "id": authority},
		"assignments": []map[string]any{{"row_number": 1, "target_id": dest["id"]}}}
	plan := post(waves+"/preview", "", cutover)
	checkReceiptIssuer := func(receipt map[string]any) {
		t.Helper()
		issuer, ok := receipt["issuer"].(map[string]any)
		if !ok || issuer["id"] != authority || issuer["source"] != "external" {
			t.Fatalf("wave receipt has issuer %v", receipt["issuer"])
		}
	}
	checkReceiptIssuer(plan)
	if stops, ok := plan["stop_renewing"].([]any); !ok || len(stops) != 1 || stops[0] != imported.SHA256Fingerprint {
		t.Fatalf("preview named the wrong certificate: %v", plan["stop_renewing"])
	}
	cutover["preview_digest"] = plan["digest"]
	cutover["issuer"] = map[string]string{"source": "external", "id": "unconfigured-orders-ca"}
	if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-unknown-ca", cutover); code != http.StatusUnprocessableEntity {
		t.Fatalf("cutover with unconfigured CA returned %d", code)
	}
	cutover["issuer"] = map[string]string{"source": "platform", "id": "trstctl-issuing-ca"}
	if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-stale-ca", cutover); code != http.StatusConflict {
		t.Fatalf("cutover with a different CA than the preview returned %d", code)
	}
	cutover["issuer"] = map[string]string{"source": "external", "id": authority}
	if path != "fresh cutover" {
		// Persist exactly the first event of a cutover, as if the process had
		// stopped before creating the identity or returning an HTTP result.
		importID := batch["id"].(string)
		digest := plan["digest"].(string)
		row := store.SwitchingWaveRow{Row: 1, IdentityID: orchestrator.SwitchingRowIdentityID(h.tenant, importID, 1),
			TargetID: dest["id"].(string), ImportedFingerprint: imported.SHA256Fingerprint}
		started := projections.SwitchingWaveCutOver{
			WaveID: orchestrator.SwitchingWaveID(h.tenant, importID, "orders-cutover\x00"+digest), ImportID: importID,
			Name: "Orders cutover", PreviewDigest: digest, CreatedBy: "import-operator", Rows: []store.SwitchingWaveRow{row},
		}
		if err := h.srv.orch.RecordSwitchingWaveCutOver(ctx, h.tenant, started, &store.SwitchingWaveAuthority{Source: "external", ID: authority}); err != nil {
			t.Fatal(err)
		}
		if path == "rollback before enrollment" {
			rolled := post("/api/v1/switching/waves/"+started.WaveID+"/rollback", "orders-rollback", map[string]string{"reason": "operator kept previous manager"})
			checkReceiptIssuer(rolled)
			if rolled["status"] != "rolled_back" {
				t.Fatalf("rollback status=%v", rolled["status"])
			}
			if code, _ := doBearer(t, h.ts, http.MethodPost, waves, token, "orders-cutover", cutover); code != http.StatusConflict {
				t.Fatalf("retry after rollback returned %d", code)
			}
			if _, err := h.store.GetIdentity(ctx, h.tenant, row.IdentityID); !store.IsNotFound(err) {
				t.Fatalf("rollback before enrollment created an identity or could not read inventory: %v", err)
			}
			return
		}
	}
	wave := post(waves, "orders-cutover", cutover)
	checkReceiptIssuer(wave)
	replayed := post(waves, "orders-cutover", cutover)
	checkReceiptIssuer(replayed)
	if replayed["id"] != wave["id"] {
		t.Fatalf("retry returned a different wave")
	}
	rows := wave["rows"].([]any)
	if len(rows) != 1 {
		t.Fatalf("cutover recorded %d rows", len(rows))
	}
	identityID := rows[0].(map[string]any)["identity_id"].(string)
	seen := map[string]bool{imported.SHA256Fingerprint: true}
	for round := 0; round < 3; round++ {
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		code, raw := doBearer(t, h.ts, http.MethodGet, "/api/v1/identities/"+identityID+"/application", token, "", nil)
		var view struct {
			Issuer      struct{ Source, ID string }
			Certificate struct{ Fingerprint string }
		}
		if err := json.Unmarshal(raw, &view); err != nil || code != http.StatusOK || view.Issuer.Source != "external" || view.Issuer.ID != authority {
			t.Fatalf("round %d: application issuer=%+v status=%d err=%v", round, view.Issuer, code, err)
		}
		got, ok := target.Imported(arn)
		leaf, err := certinfo.Inspect(got.Certificate)
		if !ok || err != nil || leaf.SHA256Fingerprint != view.Certificate.Fingerprint || seen[leaf.SHA256Fingerprint] {
			t.Fatalf("round %d: provider has the expected new leaf=%t issuer=%q fingerprint=%q err=%v", round, ok, leaf.Issuer, leaf.SHA256Fingerprint, err)
		}
		der, err := crypto.NormalizeCertificateDER(got.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyLeafSignedByCA(der, root); err != nil {
			t.Fatalf("round %d: receiving provider's leaf does not verify against the selected issuer: %v", round, err)
		}
		seen[leaf.SHA256Fingerprint] = true
		if round < 2 {
			window := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
			if queued, err := h.srv.runLifecycleOnceAt(ctx, window.Add(time.Second)); err != nil || queued != 1 {
				t.Fatalf("round %d: scheduled %d renewals, err=%v", round, queued, err)
			}
		}
	}
	if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
		t.Fatal(err)
	}
	after, err := h.store.GetSwitchingWave(ctx, h.tenant, wave["id"].(string))
	if err != nil || after.Authority.Source != "external" || after.Authority.ID != authority {
		t.Fatalf("rebuilt wave authority=%+v err=%v", after.Authority, err)
	}
}
