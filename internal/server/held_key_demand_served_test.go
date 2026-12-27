// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/store"
)

// A person points a destination at a certificate file that the host's own scan reported. The guide
// says that the host proves the key of that certificate first. Nothing that the host says afterwards
// switches that off: not the work it says it can do, not the names it reports for the file.
func TestHostCannotSwitchOffTheProofOfTheOldKey(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	announce := func(kinds ...string) {
		t.Helper()
		executors := &transport.ExecutorReport{Version: "test"}
		for _, kind := range kinds {
			executors.Kinds = append(executors.Kinds, transport.ExecutorKind{Kind: kind})
		}
		if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active", Executors: executors}); err != nil {
			t.Fatal(err)
		}
	}
	asked := func(kind, config string) bool {
		t.Helper()
		demand, err := heldkey.ForTarget(ctx, h.store, h.tenant, store.DeploymentTarget{ID: uuid.NewString(), Type: kind, Config: json.RawMessage(config)},
			agentID, []string{"pay.move.test"})
		if err != nil {
			t.Fatal(err)
		}
		return demand != nil
	}
	const nginx = `{"cert_path":"/srv/tls/pay.crt","key_path":"/srv/tls/pay.key"}`

	// The host holds only the public certificate of pay.move.test and reports it as its file.
	foreign := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	honest := foreign.finding(t, "/srv/tls/pay.crt")
	announce(agentJobKindEndpointRenew, transport.ExecutorKindHeldKeyProof)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{honest}}); err != nil || out.Recorded != 1 {
		t.Fatalf("report: %+v %v", out, err)
	}
	if !asked("nginx", nginx) {
		t.Fatal("setup: the honest report asks for no proof")
	}

	// 1. The host says no longer that it can prove a key.
	announce(agentJobKindEndpointRenew)
	if !asked("nginx", nginx) {
		t.Error("the host no longer announces that it can prove a key, and is not asked for the proof")
	}
	announce(agentJobKindEndpointRenew, transport.ExecutorKindHeldKeyProof)

	// 2. The host reports the same file without the names of its certificate.
	silent := foreign.finding(t, "/srv/tls/pay.crt")
	silent.Metadata["sans"] = "[]"
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{silent}}); err != nil {
		t.Fatalf("second report: %+v %v", out, err)
	}
	if !asked("nginx", nginx) {
		t.Error("the host reports the file without the names in its certificate, and is not asked for the proof")
	}
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{honest}}); err != nil {
		t.Fatalf("third report: %+v %v", out, err)
	}

	// 3. The new destination "files" with one file for key and certificate.
	if !asked("files", `{"cert_path":"/srv/tls/pay.crt","key_path":"/srv/tls/pay.key"}`) {
		t.Fatal("setup: a files destination with separate files asks for no proof")
	}
	if !asked("files", `{"bundle_path":"/srv/tls/pay.crt"}`) {
		t.Error("a files destination that names the same file as bundle_path asks for no proof")
	}
}

// A person points a destination at a file with the certificate of pay.move.test. The host then
// reports a certificate that it made itself in the same file and proves the key of that one.
func TestHostCannotChooseWhatItHasToProve(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	if _, err := h.client.Heartbeat(ctx, &transport.HeartbeatRequest{AgentID: h.agent, Version: "test", Status: "active",
		Executors: &transport.ExecutorReport{Version: "test", Kinds: []transport.ExecutorKind{{Kind: agentJobKindEndpointRenew}, {Kind: transport.ExecutorKindHeldKeyProof}}}}); err != nil {
		t.Fatal(err)
	}
	const path = "/srv/tls/pay.crt"
	target := store.DeploymentTarget{ID: uuid.NewString(), Type: "nginx", Config: json.RawMessage(`{"cert_path":"/srv/tls/pay.crt","key_path":"/srv/tls/pay.key"}`)}
	report := func(pair heldPair) {
		t.Helper()
		if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem", Findings: []transport.InventoryFinding{pair.finding(t, path)}}); err != nil || out.Recorded != 1 {
			t.Fatalf("report: %+v %v", out, err)
		}
	}
	attempt := func(pair heldPair) error {
		t.Helper()
		demand, err := heldkey.ForTarget(ctx, h.store, h.tenant, target, agentID, []string{"pay.move.test"})
		if err != nil || demand == nil {
			t.Fatalf("demand = %+v %v", demand, err)
		}
		next, err := crypto.GenerateHostSubjectKey("pay.move.test", []string{"pay.move.test"})
		if err != nil {
			t.Fatal(err)
		}
		defer next.Destroy()
		signature, err := crypto.SignHeldKeyProof(pair.key, pair.der, transport.HeldKeyStatement(*demand, 1, 1, next.CSRDER))
		if err != nil {
			return err
		}
		_, err = heldkey.Check(ctx, h.store, h.tenant, h.srv.caCertDER, *demand, &transport.HeldKeyProof{CertificateDER: pair.der, Signature: signature},
			heldkey.Request{JobID: 1, Attempt: 1, CSRDER: next.CSRDER, DNSNames: []string{"pay.move.test"}})
		return err
	}

	// The host shows the public certificate of pay.move.test, and a person points a destination at it.
	real := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	report(real)

	// A certificate for the same name that the host makes for itself.
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "made up", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := crypto.GeneratePKCS8(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	key, err := crypto.LockedKeyFromPKCS8(keyDER)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	csr, err := crypto.CreateHostSubjectCSR(crypto.CertificateRequestTemplate{CommonName: "pay.move.test", DNSNames: []string{"pay.move.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := crypto.SignLeafFromCSR(caDER, caKey, csr, 12*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.Inspect(der)
	if err != nil {
		t.Fatal(err)
	}
	own := heldPair{info: info, der: der, key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})}
	if err := attempt(own); err == nil {
		t.Fatal("setup: the made-up certificate answers the demand for the real one")
	} else {
		t.Logf("before the second report: %v", err)
	}
	report(own)
	if err := attempt(own); err == nil {
		t.Errorf("after one more report the host proves a certificate of %q that it made itself, and may have a real certificate for pay.move.test; the first one was of %q", info.Issuer, real.info.Issuer)
	} else {
		t.Logf("after the second report: %v", err)
	}
}

// What a scan of the network read at the destination's address is asked for, not
// what the host's own file scan names.
func TestProofAsksForTheCertificateSeenOnTheNetwork(t *testing.T) {
	h := newRoleHarnessWithDeps(t, []string{mtls.AgentRoleHost}, []string{agentJobKindEndpointRenew}, withIsolatedTenant,
		func(d *Deps) { d.LifecycleRenewBefore = time.Hour })
	ctx := t.Context()
	agentID := registeredRoleAgentID(t, h)
	served := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	reported := issueHeldPair(t, h, ctx, "pay.move.test", crypto.ECDSAP256)
	if out, err := h.client.ReportInventory(ctx, &transport.InventoryRequest{SourceKind: "filesystem",
		Findings: []transport.InventoryFinding{reported.finding(t, "/srv/tls/pay.crt")}}); err != nil || out.Recorded != 1 {
		t.Fatalf("report: %+v %v", out, err)
	}
	target := store.DeploymentTarget{ID: uuid.NewString(), Type: "nginx",
		Config: json.RawMessage(`{"cert_path":"/srv/tls/pay.crt","verify_address":"10.0.0.5:443"}`)}
	demanded := func() string {
		t.Helper()
		demand, err := heldkey.ForTarget(ctx, h.store, h.tenant, target, agentID, []string{"pay.move.test"})
		if err != nil || demand == nil || !demand.IssuerSignatureRequired {
			t.Fatalf("demand = %+v %v", demand, err)
		}
		return demand.CertificateSHA256
	}
	if got := demanded(); got != reported.info.SHA256Fingerprint {
		t.Fatalf("with no other sighting the demand is for %s, not the reported certificate", got)
	}
	source, run := uuid.NewString(), uuid.NewString()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO discovery_sources (id, tenant_id, kind, name, created_at, updated_at) VALUES ($1, $2, 'network', 'edge', now(), now())`, []any{source, h.tenant}},
		{`INSERT INTO discovery_runs (id, tenant_id, source_id, status, created_at) VALUES ($1, $2, $3, 'succeeded', now())`, []any{run, h.tenant, source}},
		{`INSERT INTO discovery_findings (id, tenant_id, run_id, source_id, kind, ref, provenance, fingerprint, discovered_at, last_seen_at)
			VALUES ($1, $2, $3, $4, 'x509_certificate', '10.0.0.5:443', 'network', $5, now(), now())`,
			[]any{uuid.NewString(), h.tenant, run, source, served.info.SHA256Fingerprint}},
	} {
		if _, err := h.store.SystemPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if got := demanded(); got != served.info.SHA256Fingerprint {
		t.Fatalf("the demand is for %s, not the certificate that the network scan saw", got)
	}
}
