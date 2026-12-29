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
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/trust/trusttest"
)

func TestServedSectigoSCMAccountRefresh(t *testing.T) {
	const child = "TRSTCTL_TEST_SCM_ACCOUNT_ROOT"
	if os.Getenv(child) != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServedSectigoSCMAccountRefresh$") // #nosec G204 G702 -- test executable with a fixed selector isolates the fixture trust root (CWE-78)
		cmd.Env = append(os.Environ(), child+"=1")
		if raw, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("SCM account refresh: %v\n%s", err, raw)
		}
		return
	}
	leaves := []string{servedCloudCertPEM(t, "payroll.example.test"), servedCloudCertPEM(t, "payroll.example.test")}
	var fingerprints []string
	for _, pem := range leaves {
		info, err := certinfo.Inspect([]byte(pem))
		if err != nil {
			t.Fatal(err)
		}
		fingerprints = append(fingerprints, info.SHA256Fingerprint)
	}
	var phase atomic.Int32
	var pages, downloads atomic.Int32
	account := trusttest.NewIsolatedHTTPSAccount(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer "+t.Name() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		generation := phase.Load()
		switch {
		case r.URL.Path == "/api/ssl/v3":
			q := r.URL.Query()
			page, err := strconv.Atoi(q.Get("page"))
			if err != nil || page < 0 || page > 1 || q.Get("filter") != "status=Issued" || q.Get("sort") != "sslId,asc" || q.Get("size") != "100" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			pages.Add(1)
			count := 1
			rows := []sectigoAccountRow{{ID: 71, Status: "Issued", Fingerprint: fingerprints[0]}}
			switch generation {
			case 1:
				rows[0].Fingerprint = fingerprints[1]
			case 3:
				count = 2 // truncated page
			case 4:
				count, rows = 0, []sectigoAccountRow{}
			case 5, 6:
				if page == 1 && generation == 6 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				count, rows = 101, nil
				for i := page * 100; i < min(100*(page+1), count); i++ {
					rows = append(rows, sectigoAccountRow{ID: 1000 + i, Status: "Issued", Fingerprint: fingerprints[0]})
				}
			}
			w.Header().Set("X-Total-Count", strconv.Itoa(count))
			_ = json.NewEncoder(w).Encode(rows)
		case strings.HasPrefix(r.URL.Path, "/api/ssl/v3/collect/"):
			id, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/api/ssl/v3/collect/"))
			if err != nil || (id != 71 && (id < 1000 || id > 1100)) || r.URL.Query().Get("format") != "pemco" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			downloads.Add(1)
			leaf := leaves[0]
			if generation == 1 || generation == 2 {
				leaf = leaves[1]
			}
			_, _ = fmt.Fprint(w, leaf)
		default:
			http.NotFound(w, r)
		}
	}))
	const ref = "env:SCM_TEST_INVENTORY"
	t.Setenv("SCM_TEST_INVENTORY", t.Name())
	h := newOperatingServedHarness(t, config.Protocols{}, bindOutboundEnvCredentialRefs("cloud_certificate", []string{account.URL}, ref),
		// Reading an account may take longer than one message to a receiver. Cut short,
		// the run would start over and ask the provider for everything again.
		func(d *Deps) { d.OutboxDeliveryTimeout = 100 * time.Millisecond })
	token := seedScopedToken(t, h.store, h.tenant, "discovery:read", "discovery:write", string(authz.PrivateEgress))
	call := func(method, path string, body any, want int) map[string]any {
		t.Helper()
		code, data := secretsReq(t, h, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s: HTTP %d, want %d: %.500s", method, path, code, want, data)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	source := call(http.MethodPost, "/api/v1/discovery/sources", map[string]any{"name": "SCM payroll", "kind": "cloud_certificate",
		"config": map[string]any{"providers": []any{map[string]any{"provider": "sectigo-scm", "endpoint": account.URL, "token_ref": ref,
			"allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, account.URL)}}}}}, http.StatusCreated)
	var lastGood string
	for generation, expected := range []string{"baseline", "compared", "unavailable", "unavailable", "compared", "compared", "unavailable"} {
		phase.Store(int32(generation))
		run := call(http.MethodPost, "/api/v1/discovery/runs", map[string]any{"source_id": source["id"]}, http.StatusCreated)
		runID := run["id"].(string)
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		read := call(http.MethodGet, "/api/v1/discovery/runs/"+runID+"?account_changes_after=0", nil, http.StatusOK)
		comparison := read["account_changes"].(map[string]any)
		items := comparison["items"].([]any)
		if comparison["status"] != expected {
			t.Fatalf("read %d: %+v", generation, read)
		}
		if expected == "unavailable" {
			if read["status"] != "failed" || len(items) != 0 {
				t.Fatalf("incomplete account affected inventory: %+v", read)
			}
			continue
		}
		if generation == 5 {
			if read["status"] != "succeeded" || len(items) != 100 || comparison["previous_run_id"] != lastGood || comparison["next_after"] != "1099" {
				t.Fatalf("first comparison page: %+v", comparison)
			}
			tail, err := h.store.CompareCAAccountRun(t.Context(), h.tenant, runID, 1099)
			if err != nil || len(tail.Items) != 1 || tail.Items[0].OrderID != "1100" || tail.Items[0].CurrentFingerprint != fingerprints[0] {
				t.Fatalf("last comparison page: %+v, %v", tail, err)
			}
			continue
		}
		if read["status"] != "succeeded" || len(items) != 1 {
			t.Fatalf("complete read %d: %+v", generation, read)
		}
		item := items[0].(map[string]any)
		if item["order_id"] != "71" || (generation != 0 && comparison["previous_run_id"] != lastGood) {
			t.Fatalf("comparison lost its record or baseline: %+v", comparison)
		}
		switch generation {
		case 0:
			if item["status"] != "observed" || item["current_fingerprint"] != fingerprints[0] {
				t.Fatalf("first record: %+v", item)
			}
		case 1:
			if item["status"] != "replaced" || item["previous_fingerprint"] != fingerprints[0] || item["current_fingerprint"] != fingerprints[1] {
				t.Fatalf("replacement: %+v", item)
			}
		case 4:
			if item["status"] != "no_longer_reported" || item["previous_fingerprint"] != fingerprints[1] {
				t.Fatalf("empty listing: %+v", item)
			}
		}
		lastGood = runID
	}
	if pages.Load() != 9 || downloads.Load() != 204 {
		t.Fatalf("provider received %d lists and %d downloads", pages.Load(), downloads.Load())
	}
	if err := h.srv.proj.Rebuild(t.Context(), h.log); err != nil {
		t.Fatal(err)
	}
	rebuilt, err := h.store.CompareCAAccountRun(t.Context(), h.tenant, lastGood, 0)
	if err != nil || len(rebuilt.Items) != 1 || rebuilt.Items[0].PreviousFingerprint != fingerprints[1] {
		t.Fatalf("after event replay: %+v, %v", rebuilt, err)
	}
}
