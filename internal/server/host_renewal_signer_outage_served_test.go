// SPDX-License-Identifier: BUSL-1.1

//go:build unix

package server

import (
	"syscall"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// A renewal meets a signer that stops answering and is then replaced, and the
// outage outlasts the certificate the renewal was going to sign. The host's own
// next attempt must bring the endpoint a certificate that is valid, with no
// restart, no operator and nothing deleted.
//
// Before, the control plane kept using the first signer process's connection, so
// the renewal failed on every attempt while readiness was green; restarting the
// control plane then signed the certificate prepared before the outage, which
// had expired, and the host installed it.
func TestServedHostRenewalHealsAfterASignerOutage(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	const usableLife = 30 * time.Second
	host := newHealingHost(t, "heal-signer.test", (crypto.IssuanceBackdateSkew() + usableLife).String(), func(h *roleHarness) (string, string) {
		root, _ := servedPrivateRoot(t, h.servedHarness, "heal-signer.test")
		return "private", root.ID
	})
	sup, ok := host.signer.(*signing.Supervisor)
	if !ok {
		t.Fatal("served signing must use a supervised child process")
	}
	fingerprint := host.issueFirst()
	// The profile bounds a renewal's lifetime.
	host.startRenewal("short-lived")
	fingerprint = host.healed("short-lived renewal", fingerprint)
	if left := time.Until(host.serving().NotAfter); left > usableLife {
		t.Fatalf("the fixture's certificate is valid for %s, want at most %s, so that the outage outlasts it", left, usableLife)
	}

	callTimeout := signing.SignerCallTimeout()
	if err := signing.SetSignerCallTimeout(500 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = signing.SetSignerCallTimeout(callTimeout) })
	stopped := sup.Pid()
	if err := syscall.Kill(stopped, syscall.SIGSTOP); err != nil {
		t.Fatalf("stop the signer: %v", err)
	}
	host.startRenewal("during-the-outage")
	channel := host.pass("signer not answering")
	prepared := time.Now()
	if err := syscall.Kill(stopped, syscall.SIGKILL); err != nil {
		t.Fatalf("end the stopped signer: %v", err)
	}
	if channel.lastOutcome != transport.JobOutcomeFailed || host.served() != fingerprint {
		t.Fatalf("renewal without a signer = %q %q", channel.lastOutcome, channel.lastDetail)
	}
	host.causeIs("signer not answering", store.RenewalCauseNotSigned, true)
	host.logged("host certificate request was not signed", `"identity_id":"`+host.identityID+`"`, "signer")
	deadline := time.Now().Add(20 * time.Second)
	for sup.Pid() == stopped || sup.Pid() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the signer was not replaced")
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := signing.SetSignerCallTimeout(callTimeout); err != nil {
		t.Fatal(err)
	}

	time.Sleep(time.Until(prepared.Add(usableLife + time.Second)))
	host.dueNow()
	host.healed("signer back", fingerprint)
}
