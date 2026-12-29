// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// emptyEnv is a getenv that resolves every variable to "" (no overrides), so the
// binary falls back to its built-in single-node defaults.
func emptyEnv(string) string { return "" }

// CR-045: journal integrity key creation is a deliberate local setup action.
// Repeating it must preserve the key used to authenticate pending ingress.
func TestRunIngressJournalKeyProvisionIsExplicitAndOneUseCR045(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "ingress-journal-v1.key")
	env := envFunc(map[string]string{"TRSTCTL_SECRETS_KEK_FILE": filepath.Join(dir, "credential-kek.bin")})
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("journal key existed before explicit provisioning: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"journal-key", "provision"}, env, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 {
		t.Fatal("provisioning printed key material to stdout")
	}
	// #nosec G304 -- the path is constructed from this test's private temporary directory
	first, err := os.ReadFile(keyPath)
	if err != nil || len(first) != 32 {
		t.Fatalf("journal key was not created at the configured path: %v", err)
	}
	defer secret.Wipe(first)
	info, err := os.Stat(keyPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("journal key is not owner-only: %v", err)
	}
	if err := run(t.Context(), []string{"journal-key", "provision"}, env, io.Discard, io.Discard); err == nil {
		t.Fatal("provisioning overwrote an existing journal key")
	}
	// #nosec G304 -- read back the same test-owned key path to prove no overwrite occurred
	again, err := os.ReadFile(keyPath)
	defer secret.Wipe(again)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("repeated provisioning changed the journal key: %v", err)
	}
}

// envFunc builds a getenv backed by a map, for exercising configuration.
func envFunc(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// TestRun_VersionFlag encodes the acceptance criterion that the binary reports
// its version and exits cleanly (no error) for both --version and -version.
func TestRun_VersionFlag(t *testing.T) {
	for _, arg := range []string{"--version", "-version"} {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), []string{arg}, emptyEnv, &stdout, &stderr); err != nil {
			t.Fatalf("run(%q) returned error: %v", arg, err)
		}
		out := stdout.String()
		if !strings.Contains(out, "trstctl") {
			t.Errorf("run(%q) printed %q to stdout, want it to contain %q", arg, out, "trstctl")
		}
		if strings.TrimSpace(out) == "" {
			t.Errorf("run(%q) printed nothing to stdout", arg)
		}
	}
}

// TestRun_ServeExternalWithoutDSNFailsFast: the serve path fails fast when
// external Postgres is selected without a DSN — no silent fallback (R4.5). The
// bundled default now actually serves an embedded single-node Postgres, so its
// full serve path is exercised by internal/server's bundled test and the
// assembled-server tests in internal/projections, not here.
func TestRun_ServeExternalWithoutDSNFailsFast(t *testing.T) {
	env := envFunc(map[string]string{"TRSTCTL_POSTGRES_MODE": "external"}) // external, no DSN
	err := run(context.Background(), nil, env, io.Discard, io.Discard)
	if err == nil {
		t.Fatal("serving with external Postgres and no DSN should fail fast")
	}
	low := strings.ToLower(err.Error())
	if !strings.Contains(low, "dsn") && !strings.Contains(low, "postgres") {
		t.Errorf("error %q should name the missing Postgres DSN", err)
	}
}

// TestRun_FIPSRequiredButInactiveFailsClosed is the served-path proof of the
// FIPS power-on self-test (PKIGOV-007 / EXC-CRYPTO-01): when --fips is set but the
// binary is not built with the FIPS module (the default `go test` build is not),
// the boot must FAIL CLOSED with a FIPS-mode error BEFORE the control plane
// serves — so a regulated deployment cannot start under an unvalidated crypto
// stack. The error returns ahead of server.Run, so the test does not boot Postgres.
//
// On a FIPS build (the `make fips-build` CI job) the module is active and there is
// nothing to fail closed on, so the assertion is skipped — the active path is
// covered by internal/crypto's FIPS suite under that build.
func TestRun_FIPSRequiredButInactiveFailsClosed(t *testing.T) {
	if crypto.FIPSEnabled() {
		t.Skip("FIPS module active in this build; the inactive fail-closed path is the non-FIPS build's job")
	}
	for _, src := range []struct {
		name string
		args []string
		env  func(string) string
	}{
		{"flag", []string{"--fips"}, emptyEnv},
		{"env", nil, envFunc(map[string]string{"TRSTCTL_FIPS": "1"})},
	} {
		t.Run(src.name, func(t *testing.T) {
			err := run(context.Background(), src.args, src.env, io.Discard, io.Discard)
			if err == nil {
				t.Fatal("run(--fips) on a non-FIPS build returned nil; want a fail-closed error before serving")
			}
			low := strings.ToLower(err.Error())
			if !strings.Contains(low, "fips") || !strings.Contains(low, "self-test") {
				t.Errorf("error %q should name the FIPS self-test failure", err)
			}
		})
	}
}

// TestRun_NoFIPSRequiredDoesNotBlockOnPOST proves the POST's known-answer test
// passes on the default build (FIPS not required), so it does not spuriously
// abort boot. We exercise it via --check-config, which resolves config (and would
// surface a crypto-init panic) without booting the server.
func TestRun_NoFIPSRequiredDoesNotBlockOnPOST(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, emptyEnv, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config) returned error: %v", err)
	}
	if !strings.Contains(stdout.String(), "crypto.fips.module_active:") {
		t.Errorf("--check-config should report the FIPS module posture; got %q", stdout.String())
	}
}

func TestRun_CheckConfigPrintsBulkheadLimits(t *testing.T) {
	env := envFunc(map[string]string{
		"TRSTCTL_BULKHEAD_API_WORKERS":    "12",
		"TRSTCTL_BULKHEAD_API_QUEUE":      "300",
		"TRSTCTL_BULKHEAD_OUTBOX_WORKERS": "6",
		"TRSTCTL_BULKHEAD_OUTBOX_QUEUE":   "144",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config) returned error: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{
		"bulkheads.api.workers: 12",
		"bulkheads.api.queue: 300",
		"bulkheads.outbox.workers: 6",
		"bulkheads.outbox.queue: 144",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("--check-config output missing %q:\n%s", want, out)
		}
	}
}

func TestConnectorTargetCLIUsesServedAPI(t *testing.T) {
	type seenReq struct {
		Method  string
		Path    string
		Auth    string
		Tenant  string
		Idem    string
		Payload map[string]any
	}
	var seen []seenReq
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := seenReq{
			Method: r.Method,
			Path:   r.URL.Path,
			Auth:   r.Header.Get("Authorization"),
			Tenant: r.Header.Get("X-Tenant-ID"),
			Idem:   r.Header.Get("Idempotency-Key"),
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&got.Payload)
		}
		seen = append(seen, got)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/connectors/targets":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"target-1","name":"edge/prod","connector":"nginx"}`)
		case "/api/v1/identities/identity-1/connector-target":
			_, _ = io.WriteString(w, `{"id":"identity-1","status":"requested"}`)
		case "/api/v1/connectors/targets/target-1/deploy":
			_, _ = io.WriteString(w, `{"id":"identity-1","status":"deployed"}`)
		default:
			t.Fatalf("unexpected CLI request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()
	env := envFunc(map[string]string{
		"TRSTCTL_URL":             ts.URL,
		"TRSTCTL_TOKEN":           "tok",
		"TRSTCTL_TENANT":          "11111111-1111-1111-1111-111111111111",
		"TRSTCTL_IDEMPOTENCY_KEY": "ssh-journey-recovery-1",
	})

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"connector", "target", "create", "--name", "edge/prod", "--connector", "nginx", "--config-json", `{"credential_ref":"secret://connectors/nginx"}`}, env, &stdout, &stderr); err != nil {
		t.Fatalf("connector target create: %v", err)
	}
	if err := run(context.Background(), []string{"connector", "target", "bind", "--identity", "identity-1", "--target", "target-1"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("connector target bind: %v", err)
	}
	if err := run(context.Background(), []string{"connector", "target", "deploy", "--identity", "identity-1", "--target", "target-1", "--reason", "deploy from CLI"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("connector target deploy: %v", err)
	}
	if len(seen) != 3 {
		t.Fatalf("requests = %+v, want create, bind, deploy", seen)
	}
	for _, got := range seen {
		if got.Auth != "Bearer tok" || got.Tenant != "11111111-1111-1111-1111-111111111111" || got.Idem != "ssh-journey-recovery-1" {
			t.Fatalf("bad auth/tenant/idempotency headers: %+v", got)
		}
	}
	if seen[0].Method != http.MethodPost || seen[0].Path != "/api/v1/connectors/targets" || seen[0].Payload["connector"] != "nginx" {
		t.Fatalf("bad create request: %+v", seen[0])
	}
	if seen[1].Path != "/api/v1/identities/identity-1/connector-target" || seen[1].Payload["target_id"] != "target-1" {
		t.Fatalf("bad bind request: %+v", seen[1])
	}
	if seen[2].Path != "/api/v1/connectors/targets/target-1/deploy" || seen[2].Payload["identity_id"] != "identity-1" || seen[2].Payload["reason"] != "deploy from CLI" {
		t.Fatalf("bad deploy request: %+v", seen[2])
	}
}

func TestConnectorContainmentCLIRequiresReviewedExactPreview(t *testing.T) {
	const targetID = "11111111-1111-4111-8111-111111111111"
	const identityID = "22222222-2222-4222-8222-222222222222"
	const agentID = "33333333-3333-4333-8333-333333333333"
	preview := map[string]any{
		"ready": true, "target_id": targetID, "target_revision": "revision-1",
		"identity_id": identityID, "expected_fingerprint": strings.Repeat("a", 64),
		"required_agent_id": agentID, "preview_fingerprint": strings.Repeat("b", 64),
	}
	var posted map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/connectors/targets/"+targetID+"/contain/preview" {
			if r.Method != http.MethodGet {
				t.Errorf("preview method = %s", r.Method)
			}
			_ = json.NewEncoder(w).Encode(preview)
			return
		}
		if r.URL.Path != "/api/v1/connectors/targets/"+targetID+"/contain" || r.Method != http.MethodPost {
			t.Errorf("unexpected containment request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Idempotency-Key") != "contain-incident-1" {
			t.Errorf("missing exact idempotency key")
		}
		if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
			t.Errorf("decode containment: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"status":"containment_queued"}`)
	}))
	defer ts.Close()
	env := envFunc(map[string]string{
		"TRSTCTL_URL": ts.URL, "TRSTCTL_TOKEN": "local-test-token",
		"TRSTCTL_TENANT":          "44444444-4444-4444-8444-444444444444",
		"TRSTCTL_IDEMPOTENCY_KEY": "contain-incident-1",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"connector", "target", "contain-preview", "--target", targetID}, env, &stdout, &stderr); err != nil {
		t.Fatalf("preview: %v", err)
	}
	previewFile := filepath.Join(t.TempDir(), "reviewed-containment.json")
	if err := os.WriteFile(previewFile, stdout.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(context.Background(), []string{"connector", "target", "contain",
		"--target", targetID, "--preview-file", previewFile, "--reason", "key compromise"},
		env, &stdout, &stderr); err != nil {
		t.Fatalf("contain: %v", err)
	}
	for key, want := range map[string]any{
		"target_revision": "revision-1", "identity_id": identityID,
		"expected_fingerprint": strings.Repeat("a", 64), "required_agent_id": agentID,
		"preview_fingerprint": strings.Repeat("b", 64), "reason": "key compromise",
	} {
		if posted[key] != want {
			t.Fatalf("contain %s=%v, want %v", key, posted[key], want)
		}
	}
	posted = nil
	preview["ready"] = false
	if raw, err := json.Marshal(preview); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(previewFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"connector", "target", "contain",
		"--target", targetID, "--preview-file", previewFile, "--reason", "key compromise"},
		env, &stdout, &stderr); err == nil || posted != nil {
		t.Fatalf("unready preview queued containment: %v %+v", err, posted)
	}
}

func TestConnectorCompromiseCLIUsesOneReviewedCommand(t *testing.T) {
	const identityID = "22222222-2222-4222-8222-222222222222"
	const targetID = "11111111-1111-4111-8111-111111111111"
	const agentID = "33333333-3333-4333-8333-333333333333"
	preview := map[string]any{
		"ready": true, "effect_free": true, "identity_id": identityID,
		"expected_version": 9, "preview_fingerprint": strings.Repeat("b", 64),
		"target": map[string]any{
			"target_id": targetID, "target_name": "qa-apache", "target_revision": "revision-2",
			"connector": "apache", "identity_id": identityID,
			"expected_fingerprint": strings.Repeat("a", 64), "required_agent_id": agentID,
		},
	}
	var posted map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/identities/"+identityID+"/compromise/preview" &&
			r.URL.Path != "/api/v1/identities/"+identityID+"/compromise" {
			t.Errorf("wrong compromise route: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/identities/"+identityID+"/compromise" {
			if r.URL.Query().Get("request_key") != "compromise-incident-1" {
				t.Errorf("status did not use original request key: %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"identity":{"status":"revoked"},"revocation":{"id":41,"destination":"revocation.publish","status":"pending","attempts":0},"containment":{"status":"containment_queued"}}`)
			return
		}
		if r.Method != http.MethodPost {
			t.Errorf("wrong method: %s", r.Method)
		}
		if strings.HasSuffix(r.URL.Path, "/preview") {
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["target_id"] != targetID {
				t.Errorf("preview did not name exact target: %+v %v", body, err)
			}
			_ = json.NewEncoder(w).Encode(preview)
			return
		}
		if r.Header.Get("Idempotency-Key") != "compromise-incident-1" {
			t.Error("execution lost incident idempotency key")
		}
		if err := json.NewDecoder(r.Body).Decode(&posted); err != nil {
			t.Errorf("decode execution: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"identity":{"status":"revoked"},"containment":{"status":"containment_queued"}}`)
	}))
	defer ts.Close()
	env := envFunc(map[string]string{
		"TRSTCTL_URL": ts.URL, "TRSTCTL_TOKEN": "local-test-token",
		"TRSTCTL_TENANT": "44444444-4444-4444-8444-444444444444",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"connector", "target", "compromise-preview",
		"--identity", identityID, "--target", targetID}, env, &stdout, &stderr); err != nil {
		t.Fatalf("preview: %v", err)
	}
	previewFile := filepath.Join(t.TempDir(), "reviewed-compromise.json")
	if err := os.WriteFile(previewFile, stdout.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := run(context.Background(), []string{"connector", "target", "compromise",
		"--preview-file", previewFile}, env, &stdout, &stderr); err == nil || posted != nil {
		t.Fatalf("compromise without a stable incident key dispatched work: %v %+v", err, posted)
	}
	if err := run(context.Background(), []string{"connector", "target", "compromise",
		"--preview-file", previewFile, "--idempotency-key", "compromise-incident-1"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("execute: %v", err)
	}
	stdout.Reset()
	if err := run(context.Background(), []string{"connector", "target", "compromise-status",
		"--identity", identityID, "--request-key", "compromise-incident-1"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("read independent effects: %v", err)
	}
	if !strings.Contains(stdout.String(), `"destination":"revocation.publish"`) {
		t.Fatalf("status omitted CA job: %s", stdout.String())
	}
	for key, want := range map[string]any{
		"target_id": targetID, "target_name": "qa-apache", "target_revision": "revision-2",
		"connector": "apache", "identity_id": identityID,
		"expected_fingerprint": strings.Repeat("a", 64), "required_agent_id": agentID,
		"expected_version": float64(9), "preview_fingerprint": strings.Repeat("b", 64),
	} {
		if posted[key] != want {
			t.Fatalf("execution %s=%v, want %v", key, posted[key], want)
		}
	}
	posted = nil
	preview["ready"] = false
	if raw, err := json.Marshal(preview); err != nil {
		t.Fatal(err)
	} else if err := os.WriteFile(previewFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"connector", "target", "compromise",
		"--preview-file", previewFile, "--idempotency-key", "compromise-incident-1"}, env, &stdout, &stderr); err == nil || posted != nil {
		t.Fatalf("unready review dispatched command: %v %+v", err, posted)
	}
}

func TestSSHCLIUsesServedJourneyAPI(t *testing.T) {
	type requestSeen struct {
		Method  string
		Path    string
		Auth    string
		Tenant  string
		Idem    string
		Payload map[string]any
	}
	var seen []requestSeen
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := requestSeen{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Tenant: r.Header.Get("X-Tenant-ID"), Idem: r.Header.Get("Idempotency-Key")}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&got.Payload)
		}
		seen = append(seen, got)
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/ssh/status":
			_, _ = io.WriteString(w, `{"served":true,"krl_version":0,"revoked_count":0}`)
		case "/api/v1/ssh/fleet":
			_, _ = io.WriteString(w, `{"hosts":[],"host_count":0,"key_count":0,"standing_key_count":0,"orphaned_key_count":0}`)
		case "/api/v1/ssh/certificates/preview":
			_, _ = io.WriteString(w, `{"ready":true,"effect_free":true,"certificate_type":"host","key_id":"edge-1"}`)
		case "/api/v1/ssh/certificates":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"certificate":"ssh-cert","certificate_type":"host","serial":8,"key_id":"edge-1"}`)
		case "/api/v1/ssh/attested-user-certs/preview":
			_, _ = io.WriteString(w, `{"capability":"F45","ready":true,"effect_free":true,"method":"k8s_sat","key_id":"kid"}`)
		case "/api/v1/ssh/attested-user-certs":
			_, _ = io.WriteString(w, `{"certificate":"ssh-cert","serial":7,"key_id":"kid","subject":"sa"}`)
		case "/api/v1/ssh/certificates/revoke":
			_, _ = io.WriteString(w, `{"served":true,"krl_version":1,"revoked_count":1}`)
		case "/api/v1/ssh/hosts/retire":
			_, _ = io.WriteString(w, `{"id":"retire-1","host":"edge-1","status":"retired"}`)
		default:
			t.Fatalf("unexpected SSH CLI request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()
	env := envFunc(map[string]string{
		"TRSTCTL_URL":    ts.URL,
		"TRSTCTL_TOKEN":  "tok",
		"TRSTCTL_TENANT": "11111111-1111-1111-1111-111111111111",
	})

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"ssh", "status"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh status: %v", err)
	}
	if err := run(context.Background(), []string{"ssh", "fleet"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh fleet: %v", err)
	}
	if err := run(context.Background(), []string{"ssh", "preview", "--type", "host", "--public-key", "ssh-ed25519 AAAA", "--key-id", "edge-1", "--principals", "edge-1.internal", "--ttl-seconds", "3600"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh preview: %v", err)
	}
	if err := run(context.Background(), []string{"ssh", "issue", "--type", "host", "--public-key", "ssh-ed25519 AAAA", "--key-id", "edge-1", "--principals", "edge-1.internal", "--ttl-seconds", "3600"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh issue: %v", err)
	}
	attestedArgs := []string{"--method", "k8s_sat", "--payload-base64", "cHJvb2Y=", "--public-key", "ssh-ed25519 AAAA", "--key-id", "kid", "--ttl-seconds", "600", "--approver", "ssh-approver", "--principals", "web", "--source-addresses", "10.0.0.0/24", "--force-command", "/usr/local/bin/deploy"}
	if err := run(context.Background(), append([]string{"ssh", "preview-attested-user"}, attestedArgs...), env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh preview-attested-user: %v", err)
	}
	if err := run(context.Background(), append([]string{"ssh", "issue-attested-user"}, attestedArgs...), env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh issue-attested-user: %v", err)
	}
	if err := run(context.Background(), []string{"ssh", "revoke", "--serial", "7", "--reason", "operator"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh revoke: %v", err)
	}
	if err := run(context.Background(), []string{"ssh", "retire-host", "--host", "edge-1", "--source", "source-1", "--run", "run-1", "--reason", "replaced"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh retire-host: %v", err)
	}
	if len(seen) != 8 {
		t.Fatalf("requests = %+v, want status, fleet, direct preview, direct issue, attested preview, attested issue, revoke, retire", seen)
	}
	for _, got := range []requestSeen{seen[0], seen[1], seen[2], seen[4]} {
		if got.Idem != "" {
			t.Fatalf("SSH read sent idempotency key: %+v", got)
		}
	}
	for _, got := range []requestSeen{seen[3], seen[5], seen[6], seen[7]} {
		if got.Auth != "Bearer tok" || got.Tenant != "11111111-1111-1111-1111-111111111111" || got.Idem == "" {
			t.Fatalf("bad auth/tenant/idempotency headers: %+v", got)
		}
	}
	if seen[1].Path != "/api/v1/ssh/fleet" {
		t.Fatalf("bad fleet request: %+v", seen[1])
	}
	if seen[2].Path != "/api/v1/ssh/certificates/preview" || seen[2].Payload["certificate_type"] != "host" {
		t.Fatalf("bad preview request: %+v", seen[2])
	}
	if seen[3].Path != "/api/v1/ssh/certificates" || seen[3].Payload["key_id"] != "edge-1" {
		t.Fatalf("bad direct issue request: %+v", seen[3])
	}
	if seen[4].Path != "/api/v1/ssh/attested-user-certs/preview" || seen[4].Payload["approver"] != "ssh-approver" {
		t.Fatalf("bad attested preview request: %+v", seen[4])
	}
	if seen[5].Payload["method"] != "k8s_sat" || seen[5].Payload["payload_base64"] != "cHJvb2Y=" || seen[5].Payload["force_command"] != "/usr/local/bin/deploy" {
		t.Fatalf("bad attested issue request: %+v", seen[5])
	}
	if seen[6].Payload["serial"].(float64) != 7 {
		t.Fatalf("bad revoke request: %+v", seen[6])
	}
	if seen[7].Payload["host"] != "edge-1" || seen[7].Payload["run_id"] != "run-1" {
		t.Fatalf("bad retire request: %+v", seen[7])
	}
}

func TestSSHCLITrustsExplicitSelfHostedCAWithoutDisablingVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/ssh/status" {
			t.Fatalf("path = %q, want /api/v1/ssh/status", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"served":true,"authority_key":"ssh-ed25519 AAAA","krl_version":0,"revoked_count":0}`)
	}))
	t.Cleanup(srv.Close)

	caPath := filepath.Join(t.TempDir(), "control-plane-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	env := envFunc(map[string]string{
		"TRSTCTL_URL":     srv.URL,
		"TRSTCTL_TOKEN":   "tok",
		"TRSTCTL_TENANT":  "11111111-1111-1111-1111-111111111111",
		"TRSTCTL_CA_FILE": caPath,
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"ssh", "status"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("ssh status with explicit CA: %v (stderr=%q)", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"served":true`) {
		t.Fatalf("ssh status output = %q", stdout.String())
	}

	badPath := filepath.Join(t.TempDir(), "not-a-ca.pem")
	if err := os.WriteFile(badPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	env = envFunc(map[string]string{
		"TRSTCTL_URL":     srv.URL,
		"TRSTCTL_TOKEN":   "tok",
		"TRSTCTL_TENANT":  "11111111-1111-1111-1111-111111111111",
		"TRSTCTL_CA_FILE": badPath,
	})
	if err := run(context.Background(), []string{"ssh", "status"}, env, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "TRSTCTL_CA_FILE") {
		t.Fatalf("invalid explicit CA error = %v, want TRSTCTL_CA_FILE failure", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestReadyCheckTargetsReadyzAndFailsClosedOnDependency503(t *testing.T) {
	if readyProbePath != "/readyz" {
		t.Fatalf("readyProbePath = %q, want /readyz", readyProbePath)
	}
	if healthProbePath != "/healthz" {
		t.Fatalf("healthProbePath = %q, want /healthz", healthProbePath)
	}
	var gotPaths []string
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotPaths = append(gotPaths, r.URL.Path)
		status := http.StatusOK
		if r.URL.Path == readyProbePath {
			status = http.StatusServiceUnavailable
		}
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(`{"status":"degraded","checks":{"db":"down"}}`)),
			Header:     make(http.Header),
			Request:    r,
		}, nil
	})}
	if err := probeURL(client, "http://127.0.0.1:8443"+healthProbePath, "health check"); err != nil {
		t.Fatalf("liveness probe should stay green for shallow /healthz: %v", err)
	}
	err := probeURL(client, "http://127.0.0.1:8443"+readyProbePath, "readiness check")
	if err == nil {
		t.Fatal("readiness probe must fail closed on /readyz 503")
	}
	if strings.Join(gotPaths, ",") != "/healthz,/readyz" {
		t.Fatalf("probe paths = %q, want /healthz then /readyz", gotPaths)
	}
	if !strings.Contains(err.Error(), "readiness check") || !strings.Contains(err.Error(), "503") {
		t.Fatalf("readiness failure should name the probe and status, got %v", err)
	}
}

// TestRun_UnknownFlagIsError ensures bad input fails loudly rather than booting.
func TestRun_UnknownFlagIsError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--no-such-flag"}, emptyEnv, &stdout, &stderr); err == nil {
		t.Fatal("run with an unknown flag returned nil, want an error")
	}
}

// TestRun_HelpExitsCleanly ensures -h/--help is treated as a clean exit, not an
// error (flag.ErrHelp must not propagate as a failure).
func TestRun_HelpExitsCleanly(t *testing.T) {
	for _, arg := range []string{"-h", "--help"} {
		var stdout, stderr bytes.Buffer
		if err := run(context.Background(), []string{arg}, emptyEnv, &stdout, &stderr); err != nil {
			t.Errorf("run(%q) returned error %v, want clean exit", arg, err)
		}
	}
}

// TestRun_CheckConfigDefault encodes that --check-config resolves and prints the
// effective configuration and exits cleanly. With no environment the binary
// reports its self-contained single-node defaults (bundled Postgres, embedded
// NATS).
func TestRun_CheckConfigDefault(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, emptyEnv, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config) returned error: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{"bundled", "embedded"} {
		if !strings.Contains(out, want) {
			t.Errorf("check-config output %q missing %q", out, want)
		}
	}
}

// TestRun_CheckConfigExternalTargets encodes the S7.4 acceptance that pointing
// at external Postgres/NATS is a supported, exercised configuration: the binary
// resolves the external targets from the environment and reports them, with the
// DSN password redacted.
func TestRun_CheckConfigExternalTargets(t *testing.T) {
	env := envFunc(map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"TRSTCTL_POSTGRES_MODE":                       "external",
		"TRSTCTL_POSTGRES_DSN":                        "postgres://trstctl:s3cretpw@db.example.com:5432/trstctl?sslmode=require",
		"TRSTCTL_NATS_MODE":                           "external",
		"TRSTCTL_NATS_URL":                            "tls://nats.example.com:4222",
		"TRSTCTL_NATS_NKEY_SEED_FILE":                 "/run/secrets/test-nats.seed",
		"TRSTCTL_NATS_EVENT_AUTH_KEY_FILE":            "/run/secrets/test-event-auth.key",
		"TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "false",
		"TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND":           "/usr/local/bin/trstctl-sign-approve",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config, external) returned error: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{"external", "db.example.com", "nats.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("check-config output %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "s3cretpw") {
		t.Errorf("check-config output leaked the DSN password: %q", out)
	}
}

func TestRun_CheckConfigAgentChannel(t *testing.T) {
	env := envFunc(map[string]string{
		"TRSTCTL_AGENT_CHANNEL_ENABLED":             "true",
		"TRSTCTL_AGENT_CHANNEL_ADDR":                ":9443",
		"TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS":      "agents.example.com:9443",
		"TRSTCTL_AGENT_CHANNEL_SERVER_NAME":         "agents.example.com",
		"TRSTCTL_AGENT_CHANNEL_CA_CERT_FILE":        "/var/lib/trstctl/agent-ca.crt",
		"TRSTCTL_AGENT_CHANNEL_HEARTBEAT_INTERVAL":  "45s",
		"TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS": "discovery.run,endpoint.verify,connector.test",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config, agent_channel) returned error: %v", err)
	}
	out := stdout.String()
	for _, want := range []string{
		"agent_channel.enabled: true",
		"agent_channel.addr: :9443",
		"agent_channel.public_address: agents.example.com:9443",
		"agent_channel.server_name: agents.example.com",
		"agent_channel.ca_cert_file: /var/lib/trstctl/agent-ca.crt",
		"agent_channel.heartbeat_interval: 45s",
		"agent_channel.claimable_job_kinds: [discovery.run endpoint.verify connector.test]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check-config output %q missing %q", out, want)
		}
	}
}

func TestRun_CheckConfigShowsCAPublicCertificateMirror(t *testing.T) {
	env := envFunc(map[string]string{
		"TRSTCTL_CA_PUBLIC_CERT_FILE": "/public-trust/issuing-ca.crt",
	})
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config, CA public mirror) returned error: %v", err)
	}
	for _, want := range []string{
		"ca.cert_file: data/ca/issuing-ca.crt",
		"ca.public_cert_file: /public-trust/issuing-ca.crt",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("check-config output %q missing %q", stdout.String(), want)
		}
	}
}

// TestRun_InvalidConfigFailsFast encodes that an invalid configuration is
// rejected before the control plane boots — external Postgres with no DSN must
// be an error, not a silent fallback.
func TestRun_InvalidConfigFailsFast(t *testing.T) {
	env := envFunc(map[string]string{"TRSTCTL_POSTGRES_MODE": "external"}) // no DSN
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err == nil {
		t.Fatal("run with external Postgres and no DSN returned nil, want a configuration error")
	}
}

// TestRun_CheckConfigShowsTelemetryOff encodes the S7.5 default: --check-config
// reports telemetry as disabled when the operator has not opted in.
func TestRun_CheckConfigShowsTelemetryOff(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, emptyEnv, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config): %v", err)
	}
	out := stdout.String()
	if !strings.Contains(out, "telemetry") {
		t.Errorf("check-config output %q should report telemetry status", out)
	}
	if !strings.Contains(out, "telemetry.enabled: false") {
		t.Errorf("check-config output %q should show telemetry disabled by default", out)
	}
}

// TestRun_CheckConfigShowsTransitKeyringDir encodes the AUD-201 follow-up
// A1/V2 operator contract: the effective transit keyring directory is visible
// in --check-config, both when configured (so an operator can confirm
// durability is on) and when empty (so the memory-only default is legible).
func TestRun_CheckConfigShowsTransitKeyringDir(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), []string{"--check-config"}, emptyEnv, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config): %v", err)
	}
	if !strings.Contains(stdout.String(), "transit.keyring_dir: \n") {
		t.Errorf("check-config output should show the empty transit.keyring_dir default, got:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	env := envFunc(map[string]string{"TRSTCTL_TRANSIT_KEYRING_DIR": "/var/lib/trstctl/transit"})
	if err := run(context.Background(), []string{"--check-config"}, env, &stdout, &stderr); err != nil {
		t.Fatalf("run(--check-config) with keyring dir: %v", err)
	}
	if !strings.Contains(stdout.String(), "transit.keyring_dir: /var/lib/trstctl/transit\n") {
		t.Errorf("check-config output should echo the configured transit.keyring_dir, got:\n%s", stdout.String())
	}
}

func TestClaimedTokenRequiresTheRunningHostAndNoOtherTenant(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no live socket", nil, "running"},
		{"explicit UUID", []string{"--tenant", "11111111-1111-4111-8111-111111111111"}, "--tenant"},
		{"tenant name", []string{"--tenant-name", "default"}, "--tenant-name"},
		{"extra argument", []string{"extra"}, "unexpected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, notes bytes.Buffer
			err := runToken(t.Context(), append([]string{"create", "--claimed"}, tc.args...), emptyEnv, &out, &notes)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
				t.Fatalf("claimed token should fail before issuing a credential, got %v, stdout length %d", err, out.Len())
			}
			if _, err := os.Stat("data/postgres"); !os.IsNotExist(err) {
				t.Fatal("a claimed token must never initialize another installation")
			}
		})
	}
}

// A misspelled scope is refused before any credential is issued or any store is
// opened, and the valid names are one command away.
func TestTokenCreateRefusesUnknownScopesAndListsTheValidOnes(t *testing.T) {
	t.Chdir(t.TempDir())
	var out, notes bytes.Buffer
	err := runToken(t.Context(), []string{"create", "--tenant", "11111111-1111-4111-8111-111111111111", "--scopes", "certs:read,certs:iss"}, emptyEnv, &out, &notes)
	if err == nil || !strings.Contains(err.Error(), `unknown scope "certs:iss"`) || !strings.Contains(err.Error(), "--list-scopes") || out.Len() != 0 {
		t.Fatalf("unknown scope = %v, stdout length %d; want a refusal naming the scope and --list-scopes", err, out.Len())
	}
	if _, err := os.Stat("data/postgres"); !os.IsNotExist(err) {
		t.Fatal("a refused scope must not initialize an installation")
	}
	out.Reset()
	if err := runToken(t.Context(), []string{"create", "--list-scopes"}, emptyEnv, &out, &notes); err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{}
	for line := range strings.Lines(out.String()) {
		name, meaning, _ := strings.Cut(line, " ")
		listed[name] = strings.TrimSpace(meaning)
	}
	for _, want := range []string{"certs:issue", "connectors:write", "audit:read"} {
		if listed[want] == "" {
			t.Errorf("--list-scopes does not say what %q allows", want)
		}
	}
}

func TestCheckConfigNamesAMisspelledSetting(t *testing.T) {
	t.Setenv("TRSTCTL_NOT_BEFORE_SKEW", "30s")
	const want = "warning: TRSTCTL_NOT_BEFORE_SKEW is not read by any trstctl program and has no effect. Did you mean TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW?"
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"--check-config"}, os.Getenv, &stdout, &stderr); err != nil || !strings.Contains(stdout.String(), want) {
		t.Fatalf("--check-config = %v\n%s\nwant %q", err, stdout.String(), want)
	}
	// A name that resembles no setting is named too, without a guess.
	t.Setenv("TRSTCTL_WIDGET_FROBNICATOR", "1")
	stdout.Reset()
	if err := run(t.Context(), []string{"--check-config"}, os.Getenv, &stdout, &stderr); err != nil ||
		!strings.Contains(stdout.String(), "warning: TRSTCTL_WIDGET_FROBNICATOR is not read by any trstctl program and has no effect.\n") {
		t.Fatalf("--check-config = %v\n%s", err, stdout.String())
	}
	// A configuration that is refused says it too: the misspelled one may be the missing one.
	t.Setenv("TRSTCTL_LOG_LEVEL", "loud")
	stderr.Reset()
	if err := run(t.Context(), []string{"--check-config"}, os.Getenv, &stdout, &stderr); err == nil || !strings.Contains(stderr.String(), want) {
		t.Fatalf("a refused configuration = %v\n%s\nwant %q", err, stderr.String(), want)
	}
}

// The start used to find this only after the database had been created and migrated.
func TestCheckConfigReadsTheMetricsToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "metrics-token")
	for token, ok := range map[string]bool{"not a token\n": false, strings.Repeat("0a", 32) + "\n": true} {
		if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_METRICS_TOKEN_FILE": path}), &out, &out)
		if ok != (err == nil) || !ok && !strings.Contains(err.Error(), "TRSTCTL_METRICS_TOKEN_FILE") {
			t.Fatalf("--check-config with the token %q = %v", token, err)
		}
	}
}
