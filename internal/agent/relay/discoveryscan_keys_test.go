// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/sshtestserver"
	"trstctl.com/trstctl/internal/discovery/netscan"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
)

// Part 4: the relay forwards what its scanner observed on the served chain,
// as hashes and check codes, beside the leaf's metadata.
func TestRelayScanSinkCarriesTheKeyObservation(t *testing.T) {
	var sink relayScanSink
	spki := strings.Repeat("a", 64)
	issuerSPKI := strings.Repeat("c", 64)
	issuerCert := strings.Repeat("d", 64)
	fingerprint := strings.Repeat("e", 64)
	keys := netscan.KeyObservation{SPKISHA256: spki, AuthorityKeyID: "bb", ChainSPKISHA256: []string{issuerSPKI}, ChainCertSHA256: []string{issuerCert}, WeakKeyChecks: []string{"key_size"}}
	if err := sink.Record(context.Background(), netscan.Found{Address: "10.0.0.1:443", Cert: certinfo.Info{SHA256Fingerprint: fingerprint, Subject: "CN=x"}, Keys: keys}); err != nil {
		t.Fatal(err)
	}
	f := sink.findings[0]
	if f.SPKISHA256 != spki || f.AuthorityKeyID != "bb" || f.ChainSPKISHA256[0] != issuerSPKI || f.ChainCertSHA256[0] != issuerCert || f.WeakKeyChecks[0] != "key_size" || f.Fingerprint != fingerprint {
		t.Fatalf("finding = %+v", f)
	}
}

// A server that holds three host keys is one target with three findings. The control plane checks
// the relay's report against that before it imports anything.
func TestSSHSweepReportsEveryHostKeyOfOneTarget(t *testing.T) {
	server, err := sshtestserver.StartWithAllKeyTypes()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	intent := DiscoveryScanIntent{
		Execution: segmentscan.ExecutionRelay, RequiredAgentRole: segmentscan.RequiredRoleNetwork,
		Mode: DiscoveryModeSSH, Targets: []string{server.Addr()}, AllowLoopback: true, Segment: "lab",
	}
	report, err := Sweep(context.Background(), intent)
	if err != nil {
		t.Fatal(err)
	}
	if report.Discovered != 1 || len(report.Findings) != 3 {
		t.Fatalf("one server with three keys: %d targets answered, %d findings", report.Discovered, len(report.Findings))
	}
	if err := segmentscan.ValidateReport(intent, report); err != nil {
		t.Fatalf("the control plane would refuse this report: %v", err)
	}
}

// A dry run contacts nobody. The control plane accepts its report, so the run ends.
func TestDryRunSweepIsAcceptedWithoutOutcomes(t *testing.T) {
	for _, mode := range []string{DiscoveryModeTLS, DiscoveryModeSSH} {
		intent := DiscoveryScanIntent{
			Execution: segmentscan.ExecutionRelay, RequiredAgentRole: segmentscan.RequiredRoleNetwork,
			Mode: mode, Targets: []string{"192.0.2.1:443", "192.0.2.2:443"}, DryRun: true, Segment: "lab",
		}
		report, err := Sweep(context.Background(), intent)
		if err != nil {
			t.Fatal(err)
		}
		if err := segmentscan.ValidateReport(intent, report); err != nil {
			t.Errorf("%s dry run: %v", mode, err)
		}
		if status, reason := segmentscan.Status(report); status != "succeeded" {
			t.Errorf("%s dry run ends %s (%s)", mode, status, reason)
		}
		report.Failed = 1
		if segmentscan.ValidateReport(intent, report) == nil {
			t.Errorf("%s dry run with an outcome was accepted", mode)
		}
	}
}
