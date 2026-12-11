// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	agentrelay "trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/ca/digicert"
	"trstctl.com/trstctl/internal/ca/digicert/digicertfake"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

func TestImportedCertificateRenewsOnHostWithCentralKeyGenerationDisabled(t *testing.T) {
	t.Run("single DNS name", func(t *testing.T) { verifyImportedHostRenewal(t, nil) })
	t.Run("two DNS names", func(t *testing.T) { verifyImportedHostRenewal(t, []string{"billing.import.example.test"}) })
}

func verifyImportedHostRenewal(t *testing.T, aliases []string) {
	t.Helper()
	const authority = "orders-external-ca"
	const name = "orders.import.example.test"
	ctx := t.Context()
	upstream, err := digicertfake.NewServer()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(upstream.Close)
	rootDER, err := crypto.NormalizeCertificateDER(upstream.RootPEM())
	if err != nil {
		t.Fatal(err)
	}
	renewBefore, err := config.Default().Lifecycle.RenewBeforeDuration()
	if err != nil {
		t.Fatal(err)
	}
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentrelay.KindEndpointRenew}, func(d *Deps) {
		d.LifecycleRenewBefore = renewBefore
		d.ExternalCAs = []ExternalCA{{ID: authority, Type: "digicert", Name: "Orders CA",
			CA: digicert.New(authority, upstream.URL(), []byte(upstream.APIKey()), digicert.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))}}
	})
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "import-test", Status: "active"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "listener.crt"), filepath.Join(dir, "listener.key")
	oldCert, oldKey := issueHostPair(t, h, name, aliases...)
	defer secret.Wipe(oldKey)
	if err := os.WriteFile(certPath, oldCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	secret.Wipe(oldKey)
	listener := importedHostListener(t, certPath, keyPath)
	token := seedScopedTokenSubject(t, h.store, h.tenant, "orders-operator", "*")
	request := func(method, path, key string, data any, want int) map[string]any {
		t.Helper()
		code, raw := doBearer(t, h.ts, method, path, token, key, data)
		if code != want {
			t.Fatalf("%s %s returned %d, want %d: %.600s", method, path, code, want, raw)
		}
		var result map[string]any
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	request(http.MethodPut, "/api/v1/tenant/key-generation", "orders-disable-central-keys",
		map[string]any{"enabled": false, "reason": "Orders keys are generated on the enrolled host"}, http.StatusOK)
	export, err := json.Marshal([]map[string]string{{"certificate_pem": string(oldCert), "owner_email": "owner@example.test", "application": "Orders"}})
	if err != nil {
		t.Fatal(err)
	}
	const imports = "/api/v1/switching/imports"
	importRequest := map[string]any{"name": "Orders existing certificate", "export": string(export)}
	importRequest["preview_digest"] = request(http.MethodPost, imports+"/preview", "", importRequest, http.StatusOK)["digest"]
	batch := request(http.MethodPost, imports, "orders-import", importRequest, http.StatusCreated)
	applySwitchingImportsPass(t, h.servedHarness, ctx)
	target := request(http.MethodPost, "/api/v1/connectors/targets", "orders-target", map[string]any{
		"name": "Orders host", "connector": "nginx", "enabled": true,
		"config": map[string]any{"executor": "agent", "required_agent_id": agentRowID(h.tenant, h.agent), "required_agent_role": mtls.AgentRoleHost,
			"cert_path": certPath, "key_path": keyPath, "verify_address": listener, "verify_server_name": name},
	}, http.StatusCreated)
	waves := imports + "/" + batch["id"].(string) + "/waves"
	handoff := map[string]any{"name": "Take over Orders renewal", "issuer": map[string]string{"source": "external", "id": authority},
		"assignments": []map[string]any{{"row_number": 1, "target_id": target["id"]}}}
	plan := request(http.MethodPost, waves+"/preview", "", handoff, http.StatusOK)
	rows := plan["rows"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["key_origin"] != "host_agent" {
		t.Fatalf("cannot hand renewal to the enrolled host: %+v", plan)
	}
	handoff["preview_digest"] = plan["digest"]
	wave := request(http.MethodPost, waves, "orders-handoff", handoff, http.StatusCreated)
	id := wave["rows"].([]any)[0].(map[string]any)["identity_id"].(string)
	state, err := agentrelay.NewHostRollbackStore(filepath.Join(dir, "rollback"), h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	profile := connector.LocalOpsConfig{AllowedRoots: []string{dir}, Actions: []connector.LocalAction{
		{LogicalName: "nginx", Command: regularHostCommand(t, "/usr/bin/true"), Timeout: 5 * time.Second},
	}}
	old, err := certinfo.Inspect(oldCert)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{old.SHA256Fingerprint: true}
	startServedExternalCADispatcher(t, h.servedHarness)
	for generation := 0; generation < 3; generation++ {
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		channel := &servedHostRelayChannel{client: h.client, identity: h.identity}
		runAgentPassAUD40(t, channel, profile, state, transport.JobOutcomeVerified)
		assertHostRenewCustodyReceiptAUD25(t, channel)
		observed, err := tlsprobe.Probe(ctx, listener, tlsprobe.WithServerName(name), tlsprobe.WithTimeout(5*time.Second))
		if err != nil || len(observed.PeerCertificates) == 0 {
			t.Fatalf("generation %d: live listener returned no certificate: %v", generation, err)
		}
		leaf := observed.PeerCertificates[0]
		if err := certinfo.VerifyHostname(leaf, name); err != nil {
			t.Fatal(err)
		}
		if err := crypto.VerifyLeafSignedByCA(leaf, rootDER); err != nil {
			t.Fatalf("generation %d: listener certificate has the wrong issuer: %v", generation, err)
		}
		info, err := certinfo.Inspect(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if !sameRenewalIdentifiers(info.DNSNames, append([]string{name}, aliases...)) {
			t.Fatalf("generation %d: listener DNS names %v differ from the imported certificate", generation, info.DNSNames)
		}
		for _, alias := range aliases {
			observed, err := tlsprobe.Probe(ctx, listener, tlsprobe.WithServerName(alias), tlsprobe.WithTimeout(5*time.Second))
			if err != nil || len(observed.PeerCertificates) == 0 {
				t.Fatalf("generation %d: no live certificate for %s: %v", generation, alias, err)
			}
			der := observed.PeerCertificates[0]
			if err := certinfo.VerifyHostname(der, alias); err != nil || crypto.SHA256Hex(der) != info.SHA256Fingerprint {
				t.Fatalf("generation %d: alias %s does not serve the reviewed certificate: %v", generation, alias, err)
			}
		}
		view := request(http.MethodGet, "/api/v1/identities/"+id+"/application", "", nil, http.StatusOK)
		if seen[info.SHA256Fingerprint] || info.SHA256Fingerprint != channel.lastCredentialFingerprint ||
			view["certificate"].(map[string]any)["fingerprint"] != info.SHA256Fingerprint || view["issuer"].(map[string]any)["id"] != authority {
			t.Fatalf("generation %d: live certificate, host receipt and application view disagree: %v", generation, err)
		}
		seen[info.SHA256Fingerprint] = true
		if generation < 2 {
			window := info.NotAfter.Add(-info.NotAfter.Sub(info.NotBefore) / 3)
			if queued, err := h.srv.runLifecycleOnceAt(ctx, window.Add(time.Second)); err != nil || queued != 1 {
				t.Fatalf("generation %d: scheduled %d renewals, error=%v", generation, queued, err)
			}
		}
	}
}

func importedHostListener(t *testing.T, certPath, keyPath string) string {
	t.Helper()
	identity, err := mtls.ServerCertFromFiles(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	identity.SetReloadCheckInterval(time.Millisecond)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.NotFoundHandler(), ReadHeaderTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- identity.ServeHTTPS(server, listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	return listener.Addr().String()
}
