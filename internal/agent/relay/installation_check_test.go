// SPDX-License-Identifier: BUSL-1.1
package relay_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

func TestInstallationCheckOnlyReadsTheReviewedService(t *testing.T) {
	const name = "orders.example.test"
	const agent = "41cd512b-3d03-4a40-80ed-cd71545ecbe1"
	leaf, key, issuer, fp := hostServerCredentialWithChain(t, name)
	other, otherKey, otherIssuer, _ := hostServerCredentialWithChain(t, name)
	chain := append(bytes.Clone(leaf), issuer...)
	alt := append(bytes.Clone(other), otherIssuer...)
	root := t.TempDir()
	files, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := files.Close(); err != nil {
			t.Error(err)
		}
	}()
	crtPath, keyPath := filepath.Join(root, "tls.pem"), filepath.Join(root, "tls.key")
	expected, err := certinfo.ExpectationFromChain(chain)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range []struct {
		label                             string
		cert, localKey, served, servedKey []byte
		change                            string
	}{
		{"exact match", chain, key, chain, key, ""},
		{"wrong files for same name", alt, otherKey, alt, otherKey, ""},
		{"wrong key", chain, otherKey, chain, key, ""},
		{"staged but not loaded", chain, key, alt, otherKey, ""},
		{"missing intermediate on listener", chain, key, leaf, key, ""},
		{"missing intermediate in files", leaf, key, chain, key, ""},
		{"third handshake still reaches old worker", chain, key, chain, key, "mixed"},
		{"unreachable", chain, key, nil, nil, ""},
		{"wrong server name", chain, key, chain, key, "name"},
		{"wrong reviewed chain", chain, key, chain, key, "issuer"},
		{"outside allowed root", chain, key, chain, key, "root"},
		{"invalid review", chain, key, chain, key, "review"},
	} {
		t.Run(sc.label, func(t *testing.T) {
			if err := os.WriteFile(crtPath, sc.cert, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(keyPath, sc.localKey, 0600); err != nil {
				t.Fatal(err)
			}
			var connections atomic.Int32
			listener, err := tlsprobe.NewSwitchingTestServer(func() ([]byte, []byte, bool) {
				if connections.Add(1)%3 == 0 && sc.change == "mixed" {
					return alt, otherKey, true
				}
				return sc.served, sc.servedKey, len(sc.served) > 0
			})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			cfg := mustJSON(t, map[string]string{"executor": "agent", "required_agent_id": agent, "cert_path": crtPath, "key_path": keyPath, "verify_address": listener.Addr, "verify_server_name": name, "reload_action": "never-run-this"})
			intent := relay.InstallationCheckIntent{
				CheckID: "405fe5ce-f45c-4152-8aa9-e740928cb154", ReviewSHA256: strings.Repeat("a", 64),
				Fingerprint: fp, ChainDigest: transport.ChainDigest(expected.ChainFingerprints),
				TargetID: "f541c9ae-ddd6-4022-a18b-3d18bddd74ed", TargetRevision: "rev-7",
			}
			if err := intent.BindHost("nginx", cfg); err != nil {
				t.Fatal(err)
			}
			if intent.RequiredAgentID != agent {
				t.Fatal("missing assignment")
			}
			profile := hostProfileForNginx(t, root)
			// No command is available. The check needs only read permission.
			profile.Actions = nil
			switch sc.change {
			case "name":
				intent.ServerName = "another.example.test"
			case "issuer":
				intent.ChainDigest = strings.Repeat("e", 64)
			case "root":
				profile.AllowedRoots = []string{t.TempDir()}
			case "review":
				intent.ReviewSHA256 = ""
			}
			encoded := mustJSON(t, intent)
			if bytes.Contains(encoded, []byte("never-run-this")) {
				t.Fatal("host check copied unrelated target settings")
			}
			ch := &fakeChannel{jobs: []relay.Job{{JobID: 101, Attempt: 1, Kind: relay.KindEndpointInstallationCheck, Payload: encoded}}}
			n, err := relay.RunOnceWithSelfUpgradeAndHostRollback(t.Context(), ch, http.DefaultClient, profile, nil, nil, nil, 1, 30)
			if err != nil || ch.redeemed != 0 || len(ch.reports) != 1 {
				t.Fatalf("read-only run err=%v redemptions=%d reports=%d", err, ch.redeemed, len(ch.reports))
			}
			cert, certErr := files.ReadFile("tls.pem")
			gotKey, keyErr := files.ReadFile("tls.key")
			defer secret.Wipe(gotKey)
			if certErr != nil || keyErr != nil || !bytes.Equal(cert, sc.cert) || !bytes.Equal(gotKey, sc.localKey) {
				t.Fatal("check altered the installed pair")
			}
			report := ch.reports[0]
			if strings.Contains(report.detail, root) || strings.Contains(report.detail, "PRIVATE KEY") || strings.Contains(report.detail, "BEGIN CERTIFICATE") {
				t.Fatal("receipt exposed local file data")
			}
			if sc.change == "mixed" && connections.Load() < 3 {
				t.Errorf("observed %d handshakes before reaching the third worker", connections.Load())
			}
			if sc.label != "exact match" {
				if n != 0 || report.outcome != relay.OutcomeFailed || report.evidence != "" || report.detail == "" {
					t.Fatal("unverified check claimed success or gave no reason")
				}
				return
			}
			if n != 1 || report.outcome != relay.OutcomeExecuted {
				t.Fatalf("verification failed: %s", report.detail)
			}
			var result relay.InstallationCheckReport
			if err := json.Unmarshal([]byte(report.detail), &result); err != nil {
				t.Fatal(err)
			}
			if err := relay.ValidateInstallationCheckReport(intent, result, report.evidence); err != nil {
				t.Fatal(err)
			}
			if len(result.Probes) != 3 || connections.Load() != 3 {
				t.Fatalf("wanted three fresh handshakes, got %d receipts and %d connections", len(result.Probes), connections.Load())
			}
			partial := result
			partial.Probes = partial.Probes[:1]
			if relay.ValidateInstallationCheckReport(intent, partial, partial.Digest()) == nil {
				t.Fatal("one handshake is not sufficient on a worker-based service")
			}
			if !result.Probes[0].Reached || result.Probes[0].ObservedFingerprint != fp || result.Probes[0].ObservedChainDigest != intent.ChainDigest || result.Probes[0].Address != listener.Addr || result.Probes[0].ServerName != name {
				t.Fatal("receipt did not identify the listener and observed chain")
			}
			for _, mutate := range []func(*relay.InstallationCheckIntent){
				func(c *relay.InstallationCheckIntent) { c.CheckID = "bfc6cbe9-e41e-48bf-811e-766daeaf7bcc" },
				func(c *relay.InstallationCheckIntent) { c.RequiredAgentID = "fd19c7bb-779d-4267-9824-72971edd4239" },
				func(c *relay.InstallationCheckIntent) { c.TargetRevision = "rev-8" },
				func(c *relay.InstallationCheckIntent) { c.ReviewSHA256 = strings.Repeat("b", 64) },
			} {
				changed := intent
				mutate(&changed)
				if relay.ValidateInstallationCheckReport(changed, result, report.evidence) == nil {
					t.Fatal("another check inherited a verified answer")
				}
			}
			for _, mutate := range []func(*transport.ProbeTranscript){
				func(p *transport.ProbeTranscript) { p.Reached = false },
				func(p *transport.ProbeTranscript) { p.Address = "elsewhere.example.test:443" },
				func(p *transport.ProbeTranscript) { p.ObservedChainDigest = "" },
				func(p *transport.ProbeTranscript) { p.ExpectedFingerprint = strings.Repeat("b", 64) },
				func(p *transport.ProbeTranscript) { p.NotAfterUnix = p.ObservedAtUnix },
				func(p *transport.ProbeTranscript) { p.Vantage = transport.VantageRelay },
			} {
				changed := result
				changed.Probes = slices.Clone(result.Probes)
				mutate(&changed.Probes[2])
				if relay.ValidateInstallationCheckReport(intent, changed, changed.Digest()) == nil {
					t.Fatal("contradictory observation passed with a recomputed digest")
				}
			}
		})
	}
}

func TestInstallationCheckNeedsAnAssignedHostAndListener(t *testing.T) {
	const agent = "41cd512b-3d03-4a40-80ed-cd71545ecbe1"
	for _, omit := range []string{"executor", "required_agent_id", "verify_address", "verify_server_name", "key_path", "cert_path"} {
		cfg := map[string]string{"executor": "agent", "required_agent_id": agent, "cert_path": "/srv/tls.pem", "key_path": "/srv/tls.key", "verify_address": "localhost:9443", "verify_server_name": "orders.example.test"}
		delete(cfg, omit)
		var intent relay.InstallationCheckIntent
		if intent.BindHost("nginx", mustJSON(t, cfg)) == nil {
			t.Fatalf("bound host without %s", omit)
		}
	}
	if !slices.Contains(relay.ClaimableKinds(), relay.KindEndpointInstallationCheck) {
		t.Fatal("host cannot claim the check")
	}
	for _, kind := range relay.ShippedJobKinds() {
		if kind.Kind == relay.KindEndpointInstallationCheck {
			if !slices.Equal(kind.Roles, []string{"host"}) || !slices.Contains(kind.Flags, "--host-exec-profile") {
				t.Fatal("check requires only a host agent with an approved local profile")
			}
			return
		}
	}
	t.Fatal("check missing from the capability inventory")
}
