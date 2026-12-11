// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

type accountHandoffFixture struct {
	keepPublicLeaf bool
	authority      *digicertfake.Server
	target         *acmtest.Server
}

func newAccountHandoffFixture(t *testing.T) accountHandoffFixture {
	t.Helper()
	authority, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authority.Close)
	target := acmtest.New("account-target", "test-receiver")
	t.Cleanup(target.Close)
	return accountHandoffFixture{authority: authority, target: target}
}

func (f accountHandoffFixture) configure(d *Deps) {
	reg := connector.NewRegistry(func(string) connector.Ops { return connector.NewHTTPOps(f.target.Client()) })
	reg.Register(acm.New("us-east-1", acm.Credentials{AccessKeyID: "account-target", SecretAccessKey: []byte("test-receiver")}, acm.WithEndpoint(f.target.URL())))
	if f.keepPublicLeaf {
		withAgentChannel(d)
		d.ProbeScannedCertificates = true
	}
	d.LifecycleRenewBefore = 31 * 24 * time.Hour
	d.ConnectorRegistry = reg
	d.ExternalCAs = []ExternalCA{{ID: "handoff-issuer", Type: "digicert", Name: "Chosen issuing account", CA: digicert.New("handoff-issuer", f.authority.URL(), []byte(f.authority.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
}

func (f accountHandoffFixture) verify(t *testing.T, h *servedHarness, run, current, superseded, oldPEM, currentPEM string) (func(), func()) {
	t.Helper()
	const imports = "/api/v1/switching/imports"
	const targetARN = "arn:aws:acm:us-east-1:111122223333:certificate/accounts"
	token := seedScopedTokenSubject(t, h.store, h.tenant, "order-operator", "*")
	post := func(path, key string, body any, want int) map[string]any {
		t.Helper()
		code, raw := doBearer(t, h.ts, http.MethodPost, path, token, key, body)
		if code != want {
			t.Fatalf("order handoff %s: HTTP %d, want %d: %.500s", path, code, want, raw)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	owner := post("/api/v1/owners", "order-owner", map[string]string{"kind": "workload", "name": "Billing owners"}, http.StatusCreated)
	target := post("/api/v1/connectors/targets", "chosen-order-target", map[string]any{"name": targetARN, "connector": "aws-acm", "enabled": true, "config": map[string]string{"region": "us-east-1", "access_key_id": "account-target", "secret_access_key_ref": "secret://connectors/aws-acm/test"}}, http.StatusCreated)
	order := map[string]any{"run_id": run, "order_id": "10", "fingerprint": current, "owner_id": owner["id"]}
	req := map[string]any{"name": "Start managing the current order", "account_order": order, "public_certificate": currentPEM}
	for _, grants := range [][]string{{"certs:write", "certs:read", "owners:read"}, {"certs:write", "certs:read", "discovery:read"}, {"certs:write", "owners:read", "discovery:read"}} {
		limited := seedScopedToken(t, h.store, h.tenant, grants...)
		code, _ := secretsReq(t, h, http.MethodPost, imports+"/preview", limited, req)
		if code != http.StatusForbidden {
			t.Fatalf("account handoff reader missing a grant: HTTP %d", code)
		}
	}
	neighbor := seedScopedTokenSubject(t, h.store, "22222222-2222-2222-2222-222222222222", "neighbor-order-operator", "*")
	code, _ := doBearer(t, h.ts, http.MethodPost, imports+"/preview", neighbor, "", req)
	if code != http.StatusConflict {
		t.Fatalf("another tenant resolved the reviewed order or received unexpected status %d", code)
	}
	delete(req, "public_certificate")
	if !f.keepPublicLeaf {
		post(imports+"/preview", "", req, http.StatusUnprocessableEntity)
		req["public_certificate"] = currentPEM
	}
	review := post(imports+"/preview", "", req, http.StatusOK)
	if review["rows"] != float64(1) || review["known"] != float64(1) || review["gap_counts"].(map[string]any)["no owner"] != nil || review["items"].([]any)[0].(map[string]any)["owner_id"] != owner["id"] {
		t.Fatalf("review did not resolve the one existing inventory record: %v", review)
	}
	req["public_certificate"] = oldPEM
	post(imports+"/preview", "", req, http.StatusConflict)
	req["public_certificate"] = currentPEM
	order["fingerprint"] = superseded
	post(imports+"/preview", "", req, http.StatusConflict)
	order["fingerprint"] = current
	if f.keepPublicLeaf {
		delete(req, "public_certificate")
	}
	req["preview_digest"] = review["digest"]
	receipt := post(imports, "stage-current-order", req, http.StatusCreated)
	applySwitchingImportsPass(t, h, t.Context())
	original, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, current)
	if err != nil || original.OwnerID != nil || original.IssuanceEventID != "" || original.IssuanceIdempotencyKey != "" {
		t.Fatalf("staging an account order took ownership of the observed leaf: %v", err)
	}
	if _, ok := f.target.Imported(targetARN); ok {
		t.Fatal("staging a read-only account order delivered a certificate")
	}
	waves := imports + "/" + receipt["id"].(string) + "/waves"
	cmd := map[string]any{"name": "Move the current order", "issuer": map[string]string{"source": "external", "id": "handoff-issuer"}, "assignments": []map[string]any{{"row_number": 1, "target_id": target["id"]}}}
	chosen := cmd["issuer"]
	delete(cmd, "issuer")
	post(waves+"/preview", "", cmd, http.StatusBadRequest)
	cmd["issuer"] = chosen
	plan := post(waves+"/preview", "", cmd, http.StatusOK)
	rows := plan["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["owner_id"] != owner["id"] || rows[0].(map[string]any)["imported_fingerprint_sha256"] != current {
		t.Fatalf("account handoff was excluded or changed the selected owner or certificate: %v", plan)
	}
	cmd["preview_digest"] = plan["digest"]
	post(waves, "issue-for-current-order", cmd, http.StatusCreated)
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	root, err := crypto.NormalizeCertificateDER(f.authority.RootPEM())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{current: true}
	for round := 0; round < 3; round++ {
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		received, ok := f.target.Imported(targetARN)
		if !ok {
			t.Fatal("chosen receiver did not get a replacement")
		}
		leaf, err := certinfo.Inspect(received.Certificate)
		if err != nil || leaf.CommonName != "orders.example.test" || seen[leaf.SHA256Fingerprint] {
			t.Fatalf("round %d: receiver certificate did not replace the selected leaf: %v", round, err)
		}
		seen[leaf.SHA256Fingerprint] = true
		der, err := crypto.NormalizeCertificateDER(received.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyLeafSignedByCA(der, root); err != nil {
			t.Fatalf("round %d: wrong signing authority: %v", round, err)
		}
		if err := certinfo.VerifyHostname(der, "billing.orders.example.test"); err != nil {
			t.Fatalf("round %d: lost the original order's second signed name: %v", round, err)
		}
		if round < 2 {
			window := leaf.NotAfter.Add(-leaf.NotAfter.Sub(leaf.NotBefore) / 3)
			if queued, err := h.srv.runLifecycleOnceAt(t.Context(), window.Add(time.Second)); err != nil || queued != 1 {
				t.Fatalf("round %d: queued %d scheduled renewals: %v", round, queued, err)
			}
		}
	}
	verifyStale := func() { post(imports+"/preview", "", req, http.StatusConflict) }
	verifyReplay := func() {
		t.Helper()
		staged, err := h.store.GetSwitchingImport(t.Context(), h.tenant, receipt["id"].(string))
		if err != nil || staged.AccountOrder == nil {
			t.Fatalf("replayed import lost its reviewed account order: %v", err)
		}
		source := staged.AccountOrder
		if source.RunID != run || source.OrderID != "10" || source.Fingerprint != current || source.OwnerID != owner["id"] {
			t.Fatalf("replayed import changed the reviewed order or its owner: %+v", source)
		}
	}
	return verifyStale, verifyReplay
}
