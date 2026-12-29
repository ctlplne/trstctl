// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package server

import (
	"encoding/json"
	"net/http"
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// Certificate requests, renewals and revocations that meet a signer that does not answer
// wait for it, and a device that enrolls is told to try again. The waiting work says what it
// waits for, is still there after more attempts than the retry budget has, and finishes
// when the signer is back. An outage of about 8 minutes used to end all of it as failed,
// and until then an identity said only that it was issuing.
func TestServedRequestsAndRevocationsWaitForTheSigner(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	h := newOperatingServedHarness(t, config.Protocols{EST: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant}})
	ctx := t.Context()
	sup, ok := h.signer.(*signing.Supervisor)
	if !ok {
		t.Fatal("served signing must use a supervised child process")
	}
	token := seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue", "certs:revoke", "incidents:read")
	owner := servedCreateID(t, h, token, "outage-owner", "/api/v1/owners", map[string]any{"kind": "service", "name": "outage-owner"})
	identity := func(name string) string {
		return servedCreateID(t, h, token, "identity-"+name, "/api/v1/identities", map[string]any{
			"kind": "x509_certificate", "name": name + ".example.test", "owner_id": owner,
		})
	}
	transition := func(id, to, reason string) {
		t.Helper()
		if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", token, to+"-"+id,
			map[string]any{"to": to, "reason": reason}); status != http.StatusOK {
			t.Fatalf("%s: %d %s", to, status, body)
		}
	}
	state := func(id string) (string, string) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+id, token, nil)
		var got struct {
			Status  string `json:"status"`
			Reason  string `json:"issuance_failure_code"`
			Renewal struct {
				Cause string `json:"cause"`
			} `json:"renewal_failure"`
		}
		if err := json.Unmarshal(body, &got); err != nil || status != http.StatusOK {
			t.Fatalf("read the identity: %d %s %v", status, body, err)
		}
		return got.Status, got.Reason + got.Renewal.Cause
	}
	// The served rules without the pauses between attempts.
	box := orchestrator.NewOutbox(h.store, orchestrator.WithCallBoundedDestinations(callBoundedOutboxDestinationNames()...),
		orchestrator.WithBackoff(func(int) time.Duration { return 0 }), orchestrator.WithCircuitBreaker(0, 0))
	deliver := func(destination string, times int) {
		t.Helper()
		for i := range times {
			did, err := box.DispatchOneScoped(ctx, h.srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{destination}})
			if err != nil || !did {
				t.Fatalf("%s attempt %d: did=%t err=%v", destination, i+1, did, err)
			}
		}
	}

	replaced, renewed := identity("replaced"), identity("renewed")
	transition(replaced, "issued", "")
	transition(renewed, "issued", "")
	deliver("ca.issue", 2)
	transition(renewed, "deployed", "")
	if status, _ := state(replaced); status != "issued" {
		t.Fatalf("before the outage the identity is %q", status)
	}

	callTimeout := signing.SignerCallTimeout()
	if err := signing.SetSignerCallTimeout(250 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signing.SetSignerCallTimeout(callTimeout) })
	stopped := sup.Pid()
	if err := syscall.Kill(stopped, syscall.SIGSTOP); err != nil {
		t.Fatalf("stop the signer: %v", err)
	}

	// A device that enrolls hears that it may ask again, not that it was refused.
	device := crypto.CertificateRequestTemplate{CommonName: "device-1.example.test", DNSNames: []string{"device-1.example.test"}}
	enroll := seedAPIToken(t, h.store, servedTestTenant)
	if status := estEnrollStatus(t, h, enroll, device); status != http.StatusServiceUnavailable {
		t.Fatalf("an EST enrollment without a signer = %d, want 503", status)
	}

	waiting := identity("waiting")
	transition(waiting, "issued", "")
	transition(replaced, "revoked", "superseded")
	transition(renewed, "renewing", "")
	const moreThanTheBudget = 12
	deliver("ca.issue", moreThanTheBudget)
	deliver("ca.renew", moreThanTheBudget)
	deliver("revocation.publish", moreThanTheBudget)
	if status, reason := state(waiting); status != "issuing" || reason != "signer_unavailable" {
		t.Fatalf("a request that waits for the signer reads %q %q, want issuing and signer_unavailable", status, reason)
	}
	if status, reason := state(renewed); status != "renewing" || reason != store.RenewalCauseSignerAway {
		t.Fatalf("a renewal that waits for the signer reads %q %q", status, reason)
	}
	// Nothing outside this installation was asked, so nothing blocks an offboarding later.
	if err := h.store.RequireTenantAgentWorkQuiescent(ctx, h.tenant); err != nil {
		t.Fatalf("the waiting work left an uncertain delivery: %v", err)
	}

	if err := syscall.Kill(stopped, syscall.SIGKILL); err != nil {
		t.Fatalf("end the stopped signer: %v", err)
	}
	for deadline := time.Now().Add(20 * time.Second); sup.Pid() == stopped || sup.Pid() == 0; time.Sleep(25 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the signer was not replaced")
		}
	}
	if err := signing.SetSignerCallTimeout(callTimeout); err != nil {
		t.Fatal(err)
	}
	deliver("ca.issue", 1)
	deliver("ca.renew", 1)
	deliver("revocation.publish", 1)
	if status, reason := state(waiting); status != "issued" || reason != "" {
		t.Fatalf("with the signer back the request reads %q %q, want issued", status, reason)
	}
	if status, reason := state(renewed); status != "deployed" || reason != "" {
		t.Fatalf("with the signer back the renewal reads %q %q, want deployed", status, reason)
	}
	if status, _ := state(replaced); status != "revoked" {
		t.Fatalf("with the signer back the revoked identity reads %q", status)
	}
	if status := estEnrollStatus(t, h, enroll, device); status != http.StatusOK {
		t.Fatalf("an EST enrollment with the signer back = %d", status)
	}
	if events := tenantEventTypes(t, h.log, h.tenant); events["certificate.recorded"] != 5 || events["certificate.revoked"] != 1 {
		t.Fatalf("the outage left %d certificates and %d revocations, want 5 and 1", events["certificate.recorded"], events["certificate.revoked"])
	}
}
