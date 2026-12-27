// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/notify"
)

// outsideHarness serves a tenant whose sync targets come from configuration, with what a
// person needs to drive a scoped sync and a removal.
type outsideHarness struct {
	*servedHarness
	t     *testing.T
	token string
}

func newOutsideHarness(t *testing.T, targets []config.SecretSyncTargetConfig, extra ...func(*Deps)) *outsideHarness {
	t.Helper()
	registry, minter, err := secretSyncTargetsFromConfig(t.Context(), targets, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(minter.Close)
	options := append([]func(*Deps){withSecretsEnabled(t, nil), func(d *Deps) { d.TenantSecretSyncTargets = registry }}, extra...)
	h := newServedHarness(t, config.Protocols{}, options...)
	registerServedTenant(t, h, "outside changes")
	return &outsideHarness{servedHarness: h, t: t,
		token: seedScopedTokenSubject(t, h.store, h.tenant, "cloud-operator", "secrets:read", "secrets:write", "certs:read")}
}

func (h *outsideHarness) request(method, path, key string, body any, want int) []byte {
	h.t.Helper()
	status, raw := secretsReqKey(h.t, h.servedHarness, method, path, h.token, key, body)
	if status != want {
		h.t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
	}
	return raw
}

func (h *outsideHarness) drain() {
	h.t.Helper()
	for range 3 {
		driveSecretOutbox(h.t, h.servedHarness)
	}
}

// reconcile runs one fresh pass of the automatic syncs, as if the drift check were due.
func (h *outsideHarness) reconcile() {
	h.t.Helper()
	h.srv.scopedSyncReconcileMu.Lock()
	h.srv.scopedSyncReconcileState = nil
	h.srv.scopedSyncReconcileMu.Unlock()
	if _, err := h.srv.ReconcileScopedSyncsOnce(h.t.Context()); err != nil {
		h.t.Fatal(err)
	}
	h.drain()
}

func (h *outsideHarness) alertDetails(kind string) []string {
	h.t.Helper()
	rows, err := h.store.SystemPool().Query(h.t.Context(),
		`SELECT convert_from(payload, 'UTF8')::jsonb->>'detail' FROM outbox
		 WHERE tenant_id = $1 AND destination = $2 AND convert_from(payload, 'UTF8')::jsonb->>'kind' = $3 ORDER BY id`,
		h.tenant, notify.DestinationSecretSync, kind)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var detail string
		if err := rows.Scan(&detail); err != nil {
			h.t.Fatal(err)
		}
		out = append(out, detail)
	}
	return out
}

func awsAccountTarget(t *testing.T, endpoint string) config.SecretSyncTargetConfig {
	return config.SecretSyncTargetConfig{TenantID: servedTestTenant, ID: "aws", Type: "aws-secrets-manager", Endpoint: endpoint,
		AllowInsecureLoopback: true, Region: "us-east-1", AccessKeyID: "test", SecretAccessRef: writeServedCredentialFile(t, "sm-secret", "test")}
}

// An automatic sync that finds a value somebody else wrote says who did it, from the
// account's trail, and holds it where the sync says so. Told to write over instead, it
// does, and does so again when the same value is put back.
func TestServedChangedSecretIsAnnouncedAndHeldOrWrittenOver(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}
	server := httptest.NewServer(account)
	t.Cleanup(server.Close)
	trail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		record, _ := json.Marshal(map[string]any{"eventName": "PutSecretValue", "eventTime": time.Now().UTC().Format(time.RFC3339),
			"sourceIPAddress": "203.0.113.9", "userIdentity": map[string]string{"arn": "arn:aws:iam::123456789012:user/mallory"},
			"requestParameters": map[string]string{"secretId": "arn:aws:secretsmanager:us-east-1:123456789012:secret:app/db-a1b2c3"}}) // #nosec G101 -- the name of a secret, not its value (CWE-798)
		_ = json.NewEncoder(w).Encode(map[string]any{"Events": []map[string]string{{"CloudTrailEvent": string(record)}}})
	}))
	t.Cleanup(trail.Close)
	session := filepath.Join(t.TempDir(), "caller.json")
	caller, _ := json.Marshal(map[string]string{"access_key_id": "ASIAOPERATOR00001", "secret_access_key": "operator-test-value",
		"session_token": "operator-test-session", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if err := os.WriteFile(session, caller, 0o600); err != nil {
		t.Fatal(err)
	}
	guard, err := egress.NewGuard(egress.Config{Enabled: true, AllowPrivate: true, AllowCIDRs: []string{"127.0.0.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)}, func(d *Deps) {
		accounts, err := awsHoneyAccountsFromConfig([]config.AWSHoneyAccountConfig{{
			TenantID: servedTestTenant, ID: "trail", AccountID: "123456789012", Regions: []string{"us-east-1"},
			IAMCredentialsRef: "file:" + session, CloudTrailCredentialsRef: "file:" + session,
			IAMEndpoint: trail.URL, CloudTrailEndpoints: map[string]string{"us-east-1": trail.URL},
			MaxTTL: "48h", PollInterval: "1m", AllowPrivate: true, AllowInsecureLoopback: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"},
		}}, d.Store, d.KEK, guard, nil)
		if err != nil {
			t.Fatal(err)
		}
		d.TenantAWSHoneyAccounts = accounts
	})
	h.request(http.MethodPost, "/api/v1/secrets/store", "value", map[string]any{"name": "shop/db", "value": "from-trstctl"}, http.StatusCreated)
	definition := map[string]any{"name": "shop", "source_prefix": "shop/", "target": "aws", "destination_prefix": "app",
		"mode": "auto", "outside_change": "hold"}
	var defined struct{ ID string }
	if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs", "define", definition, http.StatusCreated), &defined); err != nil {
		t.Fatal(err)
	}
	h.reconcile()
	text := func() string {
		got := account.get("app/db")
		if got["SecretString"] != "" {
			return got["SecretString"]
		}
		raw, _ := base64.StdEncoding.DecodeString(got["SecretBinary"])
		return string(raw)
	}
	if text() != "from-trstctl" {
		t.Fatalf("the account holds %v", account.get("app/db"))
	}

	account.set("app/db", map[string]string{"SecretString": "changed by hand"})
	h.reconcile()
	h.reconcile()
	if text() != "changed by hand" {
		t.Fatalf("a held value was written over: %v", account.get("app/db"))
	}
	alerts := h.alertDetails(notify.KindSecretChangedOutside)
	if len(alerts) != 1 || !strings.Contains(alerts[0], "app/db at the target aws") || !strings.Contains(alerts[0], "seen at") ||
		!strings.Contains(alerts[0], "arn:aws:iam::123456789012:user/mallory with PutSecretValue from 203.0.113.9") ||
		strings.Contains(alerts[0], "changed by hand") || strings.Contains(alerts[0], "from-trstctl") {
		t.Fatalf("alerts = %q", alerts)
	}
	view := string(h.request(http.MethodGet, "/api/v1/secrets/scoped-syncs/"+defined.ID, "", nil, http.StatusOK))
	if !strings.Contains(view, `"reconcile_status":"blocked"`) || !strings.Contains(view, "held at the target") || !strings.Contains(view, `"outside_change":"hold"`) {
		t.Fatalf("the sync reads %s", view)
	}

	definition["outside_change"] = "overwrite"
	h.request(http.MethodPut, "/api/v1/secrets/scoped-syncs/"+defined.ID, "overwrite", definition, http.StatusOK)
	h.reconcile()
	if text() != "from-trstctl" {
		t.Fatalf("the value was not written over: %v", account.get("app/db"))
	}
	account.set("app/db", map[string]string{"SecretString": "changed by hand"})
	h.reconcile()
	if text() != "from-trstctl" {
		t.Fatalf("the same value put back stayed: %v", account.get("app/db"))
	}
}

// A job asked for by hand stops at a value that trstctl did not put there, and replaces it
// only when told to. Its preview says so first.
func TestServedOneTimeSyncStopsAtSomebodyElsesValue(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{"app/db": {"SecretString": "set by the team"}}, mayRead: true} // #nosec G101 -- a made-up value of this test (CWE-798)
	server := httptest.NewServer(account)
	t.Cleanup(server.Close)
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)})
	h.request(http.MethodPost, "/api/v1/secrets/store", "value", map[string]any{"name": "shop/db", "value": "from-trstctl"}, http.StatusCreated)
	command := map[string]any{"name": "shop/db", "target": "aws", "remote_key": "app/db"}
	if preview := string(h.request(http.MethodPost, "/api/v1/secrets/syncs/preview", "", command, http.StatusOK)); !strings.Contains(preview, `"at_target":"changed"`) || !strings.Contains(preview, `"value_kind":"text"`) {
		t.Fatalf("preview = %s", preview)
	}
	run := func(key string) (status, lastError string) {
		var queued struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/secrets/syncs", key, command, http.StatusOK), &queued); err != nil {
			t.Fatal(err)
		}
		h.drain()
		var job struct {
			Status    string `json:"status"`
			LastError string `json:"last_error"`
		}
		if err := json.Unmarshal(h.request(http.MethodGet, "/api/v1/secrets/syncs/"+queued.JobID, "", nil, http.StatusOK), &job); err != nil {
			t.Fatal(err)
		}
		return job.Status, job.LastError
	}
	if status, why := run("first"); status != "failed" || !strings.Contains(why, "not the one trstctl last delivered") {
		t.Fatalf("job = %s %q", status, why)
	}
	if got := account.get("app/db")["SecretString"]; got != "set by the team" {
		t.Fatalf("the account holds %q", got)
	}
	command["overwrite"] = true
	if status, why := run("second"); status != "delivered" {
		t.Fatalf("job = %s %q", status, why)
	}
	// The next value of the same secret replaces what trstctl delivered without a switch.
	delete(command, "overwrite")
	h.request(http.MethodPut, "/api/v1/secrets/store/shop/db", "rotate", map[string]any{"value": "from-trstctl-2"}, http.StatusOK)
	if status, why := run("third"); status != "delivered" {
		t.Fatalf("job = %s %q", status, why)
	}
}

// What trstctl wrote into an account is listed, and removed after a preview. A value that
// somebody else changed is not deleted.
func TestServedCloudFootprintListsAndRemoves(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}
	server := httptest.NewServer(account)
	t.Cleanup(server.Close)
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{awsAccountTarget(t, server.URL)})
	for _, name := range []string{"shop/db", "shop/api"} {
		h.request(http.MethodPost, "/api/v1/secrets/store", "value-"+name, map[string]any{"name": name, "value": "v-" + name}, http.StatusCreated)
		h.request(http.MethodPost, "/api/v1/secrets/syncs", "sync-"+name, map[string]any{"name": name, "target": "aws", "remote_key": name}, http.StatusOK)
		h.drain()
	}
	listed := func() string {
		return string(h.request(http.MethodGet, "/api/v1/cloud-footprint", "", nil, http.StatusOK))
	}
	if got := listed(); !strings.Contains(got, `"name":"shop/db"`) || !strings.Contains(got, `"name":"shop/api"`) || !strings.Contains(got, `"removable":true`) {
		t.Fatalf("footprint = %s", got)
	}
	type plan struct {
		Action     string `json:"action"`
		AtTarget   string `json:"at_target"`
		PlanDigest string `json:"plan_digest"`
	}
	preview := func(name string) (out plan) {
		if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/cloud-footprint/removals/preview", "",
			map[string]any{"target": "aws", "name": name}, http.StatusOK), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	account.set("shop/api", map[string]string{"SecretString": "changed by hand"})
	if got := preview("shop/api"); got.Action != "blocked" || got.AtTarget != "changed" {
		t.Fatalf("changed value: %+v", got)
	}
	h.request(http.MethodPost, "/api/v1/cloud-footprint/removals", "stale",
		map[string]any{"target": "aws", "name": "shop/db", "plan_digest": strings.Repeat("0", 64)}, http.StatusConflict)
	ready := preview("shop/db")
	if ready.Action != "delete" || ready.AtTarget != "holds_delivered" || account.get("shop/db") == nil {
		t.Fatalf("preview: %+v", ready)
	}
	h.request(http.MethodPost, "/api/v1/cloud-footprint/removals", "remove",
		map[string]any{"target": "aws", "name": "shop/db", "plan_digest": ready.PlanDigest}, http.StatusAccepted)
	h.drain()
	if account.get("shop/db") != nil || account.get("shop/api") == nil {
		t.Fatalf("the account holds db %v, api %v", account.get("shop/db"), account.get("shop/api"))
	}
	if got := listed(); strings.Contains(got, `"name":"shop/db"`) || !strings.Contains(got, `"name":"shop/api"`) {
		t.Fatalf("footprint after removal = %s", got)
	}
}

// vaultDouble stands for an Azure vault and a Google project: flat names, one value each.
type vaultDouble struct {
	mu        sync.Mutex
	azure     map[string]string // name -> value as written (base64 where marked)
	marked    map[string]bool
	google    map[string]string // name -> base64 data
	refuseGet bool
}

func (v *vaultDouble) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	path := r.URL.Path
	if r.Method == http.MethodGet && v.refuseGet {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"Forbidden","message":"no right to read"}}`)
		return
	}
	switch {
	case path == "/secrets":
		list := []map[string]string{}
		for name := range v.azure {
			list = append(list, map[string]string{"id": "http://" + r.Host + "/secrets/" + name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"value": list})
	case strings.HasPrefix(path, "/secrets/"):
		name := strings.TrimPrefix(path, "/secrets/")
		if r.Method == http.MethodPut {
			var in struct{ Value, ContentType string }
			_ = json.Unmarshal(body, &in)
			v.azure[name], v.marked[name] = in.Value, strings.HasSuffix(in.ContentType, ";base64")
			_, _ = io.WriteString(w, `{}`)
			return
		}
		value, ok := v.azure[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		out := map[string]string{"value": value}
		if v.marked[name] {
			out["contentType"] = "application/octet-stream;base64"
		}
		_ = json.NewEncoder(w).Encode(out)
	case path == "/v1/projects/demo/secrets" && r.Method == http.MethodGet:
		list := []map[string]string{}
		for name := range v.google {
			list = append(list, map[string]string{"name": "projects/demo/secrets/" + name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"secrets": list})
	case path == "/v1/projects/demo/secrets":
		_, _ = io.WriteString(w, `{}`)
	case strings.HasSuffix(path, ":addVersion"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/projects/demo/secrets/"), ":addVersion")
		var in struct{ Payload struct{ Data string } }
		_ = json.Unmarshal(body, &in)
		v.google[name] = in.Payload.Data
		_, _ = io.WriteString(w, `{}`)
	case strings.HasSuffix(path, "/versions/latest:access"):
		name := strings.TrimSuffix(strings.TrimPrefix(path, "/v1/projects/demo/secrets/"), "/versions/latest:access")
		data, ok := v.google[name]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"payload": map[string]string{"data": data}})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// A scoped sync to a configured Key Vault and Secret Manager target reads them back: a
// value changed there shows and is written over. A role that may only write goes on from
// its receipts.
func TestServedKeyVaultAndSecretManagerAreReadBack(t *testing.T) {
	double := &vaultDouble{azure: map[string]string{}, marked: map[string]bool{}, google: map[string]string{}}
	server := httptest.NewServer(double)
	t.Cleanup(server.Close)
	token := writeServedCredentialFile(t, "cloud-token", "test-token")
	h := newOutsideHarness(t, []config.SecretSyncTargetConfig{
		{TenantID: servedTestTenant, ID: "azure", Type: "azure-key-vault", Endpoint: server.URL, AllowInsecureLoopback: true, TokenRef: token},
		{TenantID: servedTestTenant, ID: "google", Type: "gcp-secret-manager", Endpoint: server.URL, AllowInsecureLoopback: true, TokenRef: token, Project: "demo"},
	})
	h.request(http.MethodPost, "/api/v1/secrets/store", "value", map[string]any{"name": "shop/db", "value": "from-trstctl"}, http.StatusCreated)
	for _, target := range []string{"azure", "google"} {
		var defined struct{ ID string }
		if err := json.Unmarshal(h.request(http.MethodPost, "/api/v1/secrets/scoped-syncs", "define-"+target, map[string]any{
			"name": "shop-" + target, "source_prefix": "shop/", "target": target, "destination_prefix": "app-", "adopt_existing": true,
		}, http.StatusCreated), &defined); err != nil {
			t.Fatal(err)
		}
		base := "/api/v1/secrets/scoped-syncs/" + defined.ID
		plan := func(action, reason string) string {
			t.Helper()
			var view struct {
				PlanDigest string `json:"plan_digest"`
				Items      []struct{ Key, Action, Reason string }
			}
			raw := h.request(http.MethodPost, base+"/preview", "", nil, http.StatusOK)
			if err := json.Unmarshal(raw, &view); err != nil {
				t.Fatal(err)
			}
			if len(view.Items) != 1 || view.Items[0].Key != "app-db" || view.Items[0].Action != action || !strings.Contains(view.Items[0].Reason, reason) {
				t.Fatalf("%s plan %s; want app-db %s because of %q", target, raw, action, reason)
			}
			return view.PlanDigest
		}
		apply := func(key, digest string) {
			h.request(http.MethodPost, base+"/apply", key+target, map[string]any{"plan_digest": digest}, http.StatusCreated)
			h.drain()
		}
		apply("first", plan("create", ""))
		plan("unchanged", "")
		double.mu.Lock()
		if target == "azure" {
			double.azure["app-db"], double.marked["app-db"] = "changed by hand", false
		} else {
			double.google["app-db"] = base64.StdEncoding.EncodeToString([]byte("changed by hand"))
		}
		double.mu.Unlock()
		apply("second", plan("update", "drift"))
		plan("unchanged", "")
		double.mu.Lock()
		double.refuseGet = true
		double.mu.Unlock()
		plan("unchanged", "receipt-only")
		double.mu.Lock()
		double.refuseGet = false
		double.mu.Unlock()
	}
}
