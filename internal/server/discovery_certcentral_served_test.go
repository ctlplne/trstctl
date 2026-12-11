// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/trust/trusttest"
)

func TestServedCertCentralAccountRefresh(t *testing.T) {
	// Isolate the account's test root from every other network client.
	const child = "TRSTCTL_TEST_CERTCENTRAL_ROOT"
	if os.Getenv(child) != "1" {
		for _, mode := range []string{"fingerprint", "retained"} {
			t.Run(mode, func(t *testing.T) {
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServedCertCentralAccountRefresh$") // #nosec G204 G702 -- runs this test executable with fixed arguments and no shell (CWE-78)
				cmd.Env = append(os.Environ(), child+"=1", "TRSTCTL_TEST_ORDER_MATERIAL="+mode)
				if raw, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("served account refresh: %v\n%s", err, raw)
				}
			})
		}
		return
	}
	initial := servedCloudCertPEM(t, "orders.example.test")
	replacement := servedCloudCertPEM(t, "orders.example.test", "billing.orders.example.test")
	other := servedCloudCertPEM(t, "billing.example.test")
	var phase atomic.Int64
	account := trusttest.NewIsolatedHTTPSAccount(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-DC-DEVKEY") != t.Name() || r.Method != http.MethodGet {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/services/v2/order/certificate" {
			offset, err := strconv.Atoi(r.URL.Query().Get("offset"))
			if err != nil || offset < 0 || offset > 1 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			total, certID := 2, 100+offset
			switch phase.Load() {
			case 1:
				total, certID = 1, 102
			case 2:
				if offset == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			case 3:
				_ = json.NewEncoder(w).Encode(map[string]any{"page": map[string]int{"offset": 0, "total": 0}, "orders": []any{}})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"page": map[string]int{"offset": offset, "total": total},
				"orders": []any{map[string]any{"id": 10 + offset, "status": "issued", "certificate": map[string]int{"id": certID}}}})
			return
		}
		switch r.URL.Path {
		case "/services/v2/certificate/100/download/format/pem_all":
			_, _ = fmt.Fprint(w, initial)
		case "/services/v2/certificate/101/download/format/pem_all":
			_, _ = fmt.Fprint(w, other)
		case "/services/v2/certificate/102/download/format/pem_all":
			_, _ = fmt.Fprint(w, replacement)
		default:
			http.NotFound(w, r)
		}
	}))
	const ref = "env:TRSTCTL_TEST_CERTCENTRAL_ACCOUNT"
	t.Setenv("TRSTCTL_TEST_CERTCENTRAL_ACCOUNT", t.Name())
	handoff := newAccountHandoffFixture(t)
	handoff.keepPublicLeaf = os.Getenv("TRSTCTL_TEST_ORDER_MATERIAL") == "retained"
	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("cloud_certificate", []string{account.URL}, ref), handoff.configure)
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", "certs:read", string(authz.PrivateEgress))
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		code, data := secretsReq(t, h, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s returned HTTP %d, want %d: %.700s", method, path, code, want, data)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	source := call(http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "CertCentral managed orders", "kind": "cloud_certificate",
		"config": map[string]any{"providers": []any{map[string]any{"provider": "digicert-certcentral", "endpoint": account.URL, "token_ref": ref,
			"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, account.URL)}}}}}, http.StatusCreated)
	known := []map[int]string{{10: initial, 11: other}, {10: replacement}, {}, {}}
	var completedIDs []string
	var verifyStale, verifyReplay func()
	for generation, expected := range known {
		phase.Store(int64(generation))
		queued := call(http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source["id"]}, http.StatusCreated)
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		id := queued["id"].(string)
		run := call(http.MethodGet, "/api/v1/discovery/runs/"+id, nil, http.StatusOK)
		completedIDs = append(completedIDs, id)
		read := call(http.MethodGet, "/api/v1/discovery/runs/"+id+"?account_changes_after=0", nil, http.StatusOK)
		comparison := read["account_changes"].(map[string]any)
		items := comparison["items"].([]any)
		switch generation {
		case 0:
			if comparison["status"] != "baseline" || len(items) != 2 || items[0].(map[string]any)["status"] != "observed" {
				t.Fatalf("first account read: %+v", comparison)
			}
		case 1:
			oldLeaf, err := certinfo.Inspect([]byte(initial))
			if err != nil {
				t.Fatal(err)
			}
			newLeaf, err := certinfo.Inspect([]byte(replacement))
			if err != nil {
				t.Fatal(err)
			}
			if comparison["status"] != "compared" || comparison["previous_run_id"] != completedIDs[0] || len(items) != 2 {
				t.Fatalf("second account read: %+v", comparison)
			}
			first, second := items[0].(map[string]any), items[1].(map[string]any)
			if first["status"] != "replaced" || first["previous_fingerprint"] != oldLeaf.SHA256Fingerprint ||
				first["current_fingerprint"] != newLeaf.SHA256Fingerprint || second["order_id"] != "11" || second["status"] != "no_longer_reported" {
				t.Fatalf("order comparison: %+v", comparison)
			}
			for _, fp := range []string{oldLeaf.SHA256Fingerprint, newLeaf.SHA256Fingerprint} {
				record := call(http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+strings.ToUpper(fp), nil, http.StatusOK)
				if record["fingerprint"] != fp || record["tenant_id"] != h.tenant || record["id"] == "" {
					t.Fatal("account inspection returned a different inventory certificate")
				}
				byID := call(http.MethodGet, "/api/v1/certificates/"+record["id"].(string), nil, http.StatusOK)
				if byID["fingerprint"] != fp {
					t.Fatal("certificate inspection and inventory ID disagree")
				}
			}
			call(http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256=10", nil, http.StatusBadRequest)
			call(http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+strings.Repeat("f", 64), nil, http.StatusNotFound)
			limited := seedScopedToken(t, h.store, h.tenant, "discovery:read")
			status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+newLeaf.SHA256Fingerprint, limited, nil)
			if status != http.StatusForbidden {
				t.Fatalf("inventory certificate without certs:read: HTTP %d", status)
			}
			const neighbor = "22222222-2222-2222-2222-222222222222"
			registerServedTenantID(t, h, neighbor, "neighboring inventory")
			neighborToken := seedScopedToken(t, h.store, neighbor, "certs:read")
			status, _ = doBearer(t, h.ts, http.MethodGet, "/api/v1/certificates/by-fingerprint?sha256="+newLeaf.SHA256Fingerprint, neighborToken, "", nil)
			if status != http.StatusNotFound {
				t.Fatalf("read of another tenant's fingerprint: HTTP %d", status)
			}
			verifyStale, verifyReplay = handoff.verify(t, h, id, newLeaf.SHA256Fingerprint, oldLeaf.SHA256Fingerprint, initial, replacement)
		case 2:
			verifyStale()
			if comparison["status"] != "unavailable" || len(items) != 0 {
				t.Fatalf("partial pagination generated a comparison: %+v", comparison)
			}
		case 3:
			verifyStale()
			if comparison["previous_run_id"] != completedIDs[1] || comparison["status"] != "compared" || len(items) != 1 ||
				items[0].(map[string]any)["status"] != "no_longer_reported" {
				t.Fatalf("complete empty account must compare with last complete read: %+v", comparison)
			}
		}

		wantStatus := "succeeded"
		if generation == 2 {
			wantStatus = "failed"
		}
		if run["status"] != wantStatus {
			t.Fatalf("generation %d: run %+v", generation, run)
		}
		rows := call(http.MethodGet, "/api/v1/discovery/findings?run_id="+id, nil, http.StatusOK)["items"].([]any)
		if len(rows) != len(expected) {
			t.Fatalf("generation %d: %d findings, want %d", generation, len(rows), len(expected))
		}
		for _, raw := range rows {
			row := raw.(map[string]any)
			meta := row["metadata"].(map[string]any)
			matched := false
			for order, pem := range expected {
				if row["ref"] != fmt.Sprintf("%s/services/v2/order/certificate/%d", account.URL, order) {
					continue
				}
				info, err := certinfo.Inspect([]byte(pem))
				certID := strconv.Itoa(90 + order)
				if generation == 1 {
					certID = "102"
				}
				if err != nil || row["fingerprint"] != info.SHA256Fingerprint || meta["provider_certificate_id"] != certID {
					t.Fatalf("wrong certificate on order %d, generation %d", order, generation)
				}
				matched = true
			}
			if !matched {
				t.Fatalf("unexpected finding in generation %d: %v", generation, row["ref"])
			}
		}
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	verifyReplay()
	rebuilt, err := h.store.CompareCAAccountRun(t.Context(), h.tenant, completedIDs[1], 0)
	if err != nil || rebuilt.Status != "compared" || rebuilt.PreviousRunID != completedIDs[0] || len(rebuilt.Items) != 2 ||
		rebuilt.Items[0].PreviousCertificate != "100" || rebuilt.Items[0].CurrentCertificate != "102" {
		t.Fatalf("account history after replay: %+v err=%v", rebuilt, err)
	}
}
