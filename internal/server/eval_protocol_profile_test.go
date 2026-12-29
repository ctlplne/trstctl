// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest"
)

const evalProtocolTenant = "11111111-1111-4111-8111-111111111111"

func TestEvalProfileEnablesEveryServedProtocolForOneTenant(t *testing.T) {
	cfg := config.Default()
	cfg.Protocols.Profile = config.ProtocolProfileEval
	cfg.Protocols.EvalTenantID = evalProtocolTenant

	got, err := evalProtocolProfileFromConfig(cfg)
	if err != nil {
		t.Fatalf("evalProtocolProfileFromConfig: %v", err)
	}

	for name, toggle := range map[string]config.ProtocolToggle{
		"acme": got.ACME,
		"est":  got.EST,
		"scep": got.SCEP,
		"cmp":  got.CMP,
		"tsa":  got.TSA,
		"ssh":  got.SSH,
	} {
		if !toggle.Enabled || toggle.TenantID != evalProtocolTenant {
			t.Errorf("%s = %+v, want enabled and tenant %s", name, toggle, evalProtocolTenant)
		}
	}
	if !got.SPIFFE.Enabled || got.SPIFFE.TenantID != evalProtocolTenant {
		t.Errorf("spiffe = %+v, want enabled and tenant %s", got.SPIFFE, evalProtocolTenant)
	}
	if got.SPIFFE.TrustDomain != config.DefaultEvalSPIFFETrustDomain {
		t.Errorf("spiffe trust domain = %q, want %q", got.SPIFFE.TrustDomain, config.DefaultEvalSPIFFETrustDomain)
	}
	if got.KMIP.Enabled {
		t.Fatal("eval enrollment profile must not silently enable the separately gated KMIP listener")
	}
}

func TestProductionDefaultsKeepProtocolsDisabled(t *testing.T) {
	cfg := config.Default()
	got, err := evalProtocolProfileFromConfig(cfg)
	if err != nil {
		t.Fatalf("evalProtocolProfileFromConfig: %v", err)
	}

	if got.ACME.Enabled || got.EST.Enabled || got.SCEP.Enabled || got.CMP.Enabled || got.TSA.Enabled || got.SPIFFE.Enabled || got.SSH.Enabled || got.KMIP.Enabled {
		t.Fatalf("default protocols = %+v, want every protocol disabled", got)
	}
}

func TestEvalProfileActivationReplaysAndStaysTenantBound(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")})
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })

	protocols := config.Default().Protocols
	protocols.Profile = config.ProtocolProfileEval
	protocols.EvalTenantID = evalProtocolTenant
	firstServed := &servedProtocols{names: append([]string(nil), evalProtocolNames...)}
	first, err := newEvalProtocolProfileControl(ctx, protocols, firstServed, log)
	if err != nil {
		t.Fatalf("new control: %v", err)
	}
	if first.gate.Active() {
		t.Fatal("fresh eval profile must wait for the first-run activation action")
	}
	if _, err := first.Activate(ctx, "22222222-2222-4222-8222-222222222222", "wrong-tenant"); !errors.Is(err, api.ErrProtocolProfileTenantMismatch) {
		t.Fatalf("cross-tenant activation error = %v, want tenant mismatch", err)
	}
	if _, err := first.Activate(ctx, evalProtocolTenant, "activate-once"); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	secondServed := &servedProtocols{names: append([]string(nil), evalProtocolNames...)}
	second, err := newEvalProtocolProfileControl(ctx, protocols, secondServed, log)
	if err != nil {
		t.Fatalf("replay control: %v", err)
	}
	if !second.gate.Active() {
		t.Fatal("restart replay did not restore eval protocol activation")
	}
}

// B8-01: activating the evaluation protocols bound the Workload API socket only
// after the activation was accepted, so a path the host cannot bind stopped the
// whole server. The socket is bound first: a failure refuses the activation,
// records nothing and leaves the gate closed, and a later attempt can succeed.
func TestEvalProfileActivationRefusesASocketItCannotBind(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	protocols := config.Default().Protocols
	protocols.Profile = config.ProtocolProfileEval
	protocols.EvalTenantID = evalProtocolTenant
	control, err := newEvalProtocolProfileControl(ctx, protocols, &servedProtocols{names: append([]string(nil), evalProtocolNames...)}, log)
	if err != nil {
		t.Fatal(err)
	}
	bindErr := errors.New("listen unix /too/long: bind: invalid argument")
	control.bindWorkloadAPI = func() (net.Listener, error) { return nil, bindErr }
	var served net.Listener
	control.serveWorkloadAPI = func(ln net.Listener) { served = ln }
	if _, err := control.Activate(ctx, evalProtocolTenant, "first"); !errors.Is(err, api.ErrProtocolProfileNotReady) || !errors.Is(err, bindErr) {
		t.Fatalf("activation with an unbindable socket = %v, want a refusal that names the cause", err)
	}
	if control.gate.Active() || served != nil {
		t.Fatal("the refused activation opened the protocol gate")
	}
	if err := log.Replay(ctx, 0, func(event events.Event) error {
		if event.Type == protocolEvalProfileActivatedEvent {
			t.Error("the refused activation was recorded, so the next start would stop on the same socket")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	control.bindWorkloadAPI = func() (net.Listener, error) { return ln, nil }
	if status, err := control.Activate(ctx, evalProtocolTenant, "second"); err != nil || !status.Active || served != ln {
		t.Fatalf("activation after the socket was fixed = %+v/%v, listener handed over = %v", status, err, served == ln)
	}
}

func TestEvalProfileActivationPassesProductionPrivacyVocabulary(t *testing.T) {
	ctx := context.Background()
	log, err := eventstest.OpenFixture(
		ctx,
		config.NATS{Mode: config.NATSEmbedded, StoreDir: filepath.Join(t.TempDir(), "nats")},
		events.WithRequiredPrivacyEventPolicies(),
	)
	if err != nil {
		t.Fatalf("events.Open: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })

	protocols := config.Default().Protocols
	protocols.Profile = config.ProtocolProfileEval
	protocols.EvalTenantID = evalProtocolTenant
	served := &servedProtocols{names: append([]string(nil), evalProtocolNames...)}
	control, err := newEvalProtocolProfileControl(ctx, protocols, served, log)
	if err != nil {
		t.Fatalf("new control: %v", err)
	}
	if _, err := control.Activate(ctx, evalProtocolTenant, "activate-under-production-privacy-gate"); err != nil {
		t.Fatalf("Activate with production privacy vocabulary: %v", err)
	}
}

func TestEvalProfileProtocolsEnabledInAssembledServer(t *testing.T) {
	cfg := config.Default()
	cfg.Protocols.Profile = config.ProtocolProfileEval
	cfg.Protocols.EvalTenantID = servedTestTenant
	cfg.Protocols.SPIFFE.SocketPath = t.TempDir() + "/workload.sock"
	cfg.Protocols.RAKeyFile = t.TempDir() + "/protocol-ra.key"
	cfg.Protocols.TSACertFile = t.TempDir() + "/tsa.crt"
	protocols, err := evalProtocolProfileFromConfig(cfg)
	if err != nil {
		t.Fatalf("evalProtocolProfileFromConfig: %v", err)
	}

	h := newServedHarness(t, protocols, func(d *Deps) {
		d.PAM = PAMConfig{
			Enabled: true, Attestors: []attest.Attestor{servedPAMAttestor{}},
			SSHTargets: []PAMSSHTarget{{
				TenantID: servedTestTenant, ID: "activation-target", Host: "127.0.0.1", Port: 22,
				Principals: []string{config.DefaultEvalSSHUserPrincipal},
			}},
		}
	})
	if got := h.srv.ServedProtocols(); len(got) != 0 {
		t.Fatalf("ServedProtocols() before wizard activation = %v, want none", got)
	}
	checkProtocolCatalog := func(active bool) {
		t.Helper()
		reader := seedScopedToken(t, h.store, h.tenant, "certs:read", "capabilities:read")
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/capabilities", reader, nil)
		var view struct {
			Operations []struct {
				ID    string `json:"operation_id"`
				State string `json:"state"`
			} `json:"operations"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &view) != nil {
			t.Fatalf("capabilities HTTP %d", status)
		}
		found := 0
		for _, op := range view.Operations {
			if op.ID != "getSSHStatus" && op.ID != "getSSHKRLFleet" && op.ID != "listWorkloadJWTKeys" {
				continue
			}
			found++
			if (active && op.State != "allowed" && op.State != "scoped") || (!active && op.State != "unavailable") {
				t.Errorf("activation %v: %s advertised %s", active, op.ID, op.State)
			}
		}
		if found != 3 {
			t.Fatalf("got %d profile operations", found)
		}
	}
	checkProtocolCatalog(false)
	// Setup itself must be offered only inside the selected evaluation workspace.
	const other = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, other, "Other workspace")
	for _, tenant := range []string{h.tenant, other} {
		setupReader := seedScopedToken(t, h.store, tenant, "capabilities:read", "issuers:read", "issuers:write")
		status, data := secretsReq(t, h, http.MethodGet, "/api/v1/capabilities", setupReader, nil)
		var view struct {
			Operations []struct {
				ID    string `json:"operation_id"`
				State string `json:"state"`
			} `json:"operations"`
		}
		if status != http.StatusOK || json.Unmarshal(data, &view) != nil {
			t.Fatalf("setup capabilities HTTP %d", status)
		}
		var seen int
		for _, op := range view.Operations {
			if op.ID != "getProtocolProfile" && op.ID != "activateProtocolProfile" {
				continue
			}
			seen++
			if tenant == other && op.State != "unavailable" || tenant == h.tenant && op.State != "allowed" && op.State != "scoped" {
				t.Errorf("bound=%v: %s advertised %s", tenant == h.tenant, op.ID, op.State)
			}
		}
		if seen != 2 {
			t.Fatalf("found %d setup operations, want two", seen)
		}
	}
	// The product API is mounted separately from the public SSH listener.
	// Its authority, preview and issuance must obey the same activation event.
	sshToken := seedScopedToken(t, h.store, h.tenant, "certs:issue", "certs:read")
	request := map[string]any{
		"certificate_type": "user", "key_id": "activation-check",
		"principals": []string{config.DefaultEvalSSHUserPrincipal}, "ttl_seconds": 300,
		"public_key": string(genSSHKey(t, filepath.Join(t.TempDir(), "activation-key"))),
	}
	checkSSH := func(active bool, key string, wantIssued int) {
		t.Helper()
		// Both personal and gateway SSH sessions resolve the target before signing.
		if history, err := h.srv.pam.configuredSSHTarget(t.Context(), h.tenant, "activation-target"); err != nil || history.ID != "activation-target" {
			t.Fatal("configured target should remain available for historical attribution")
		}
		target, err := h.srv.pam.sshTarget(t.Context(), h.tenant, "activation-target")
		if active && (err != nil || target.ID != "activation-target") {
			t.Errorf("active PAM SSH target unavailable: %v", err)
		} else if !active && (!errors.Is(err, api.ErrPAMRejected) || target.ID != "") {
			t.Error("PAM SSH target available before evaluation activation")
		}
		for _, path := range []string{"/api/v1/ssh/status", "/api/v1/ssh/krl/receipts", "/api/v1/ssh/certificates/preview", "/api/v1/ssh/certificates"} {
			var status int
			var raw []byte
			want := http.StatusOK
			switch path {
			case "/api/v1/ssh/certificates/preview":
				status, raw = secretsReq(t, h, http.MethodPost, path, sshToken, request)
			case "/api/v1/ssh/certificates":
				status, raw = secretsReqKey(t, h, http.MethodPost, path, sshToken, key, request)
				want = http.StatusCreated
			default:
				status, raw = secretsReq(t, h, http.MethodGet, path, sshToken, nil)
			}
			if !active {
				want = http.StatusServiceUnavailable
				if bytes.Contains(raw, []byte("authority_key")) || bytes.Contains(raw, []byte("ssh-ed25519")) {
					t.Errorf("%s returned SSH material before evaluation activation", path)
				}
			}
			if status != want {
				t.Errorf("activation %v: %s HTTP %d, want %d", active, path, status, want)
			}
		}
		if n := countSSHWorkflowEvents(t, h, "ssh.cert.issued"); n != wantIssued {
			t.Errorf("activation %v: got %d issuance events, want %d", active, n, wantIssued)
		}
	}
	checkSSH(false, "before-ssh-activation", 0)
	response, err := h.ts.Client().Get(h.ts.URL + "/directory")
	if err != nil {
		t.Fatalf("pre-activation ACME directory: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("pre-activation ACME directory status = %d, want 503", response.StatusCode)
	}

	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write")
	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/setup/protocols/activate", token, "activate-eval-protocols", nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"active":true`)) {
		t.Fatalf("activate eval protocols: status=%d body=%s", status, body)
	}
	if !h.hasEvent(t, protocolEvalProfileActivatedEvent) {
		t.Fatal("wizard activation did not append the tenant-bound protocol profile event")
	}
	want := []string{"acme", "est", "scep", "cmp", "ssh", "tsa", "spiffe"}
	if got := h.srv.ServedProtocols(); !slices.Equal(got, want) {
		t.Fatalf("ServedProtocols() = %v, want %v", got, want)
	}
	checkProtocolCatalog(true)
	checkSSH(true, "after-ssh-activation", 1)
	checkSSH(true, "after-ssh-activation", 1)
	response, err = h.ts.Client().Get(h.ts.URL + "/directory")
	if err != nil {
		t.Fatalf("active ACME directory: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("active ACME directory status = %d, want 200", response.StatusCode)
	}
}
