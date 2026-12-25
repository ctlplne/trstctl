// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/custody"
)

// Host-generated renewal: what goes up, and what never does (epic B2).
//
// The claim this epic makes to an operator is narrow and checkable: for a target
// marked agent-executed, the private key is generated on the host and the
// control plane never sees it. These tests hold that line at the one place it
// could be broken silently — the bytes the agent puts on the wire.

// renewChannel is a fakeChannel that can also sign, and records the CSR it was
// asked to sign so a test can inspect exactly what left the host.
type renewChannel struct {
	fakeChannel
	signed    [][]byte
	signErr   error
	certPEM   []byte
	chainPEM  []byte
	fpr       string
	signCalls int
	custody   []custody.Record
}

func (r *renewChannel) SignJobCSR(_ context.Context, _ int64, _ int, csrDER []byte) ([]byte, []byte, string, error) {
	r.signCalls++
	r.signed = append(r.signed, append([]byte(nil), csrDER...))
	if r.signErr != nil {
		return nil, nil, "", r.signErr
	}
	if bytes.Equal(r.certPEM, []byte("ISSUED-LEAF\n")) {
		cert, chain, fingerprint, err := signHostCSRForTest(csrDER)
		if err != nil {
			return nil, nil, "", err
		}
		r.certPEM, r.chainPEM, r.fpr = cert, chain, fingerprint
	}
	return r.certPEM, r.chainPEM, r.fpr, nil
}

func (r *renewChannel) ReportJobResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, _ string, record custody.Record) (bool, error) {
	r.custody = append(r.custody, record)
	return r.ReportJobResult(ctx, jobID, attempt, outcome, detail, evidence)
}

func (r *renewChannel) ReportHostRenewResultWithCustody(ctx context.Context, jobID int64, attempt int,
	outcome, detail, evidence, fingerprint string, record custody.Record, _, _, _ string) (bool, error) {
	return r.ReportJobResultWithCustody(ctx, jobID, attempt, outcome, detail, evidence, fingerprint, record)
}

func renewJob(t *testing.T, intent relay.DeployIntent) relay.Job {
	t.Helper()
	payload, err := json.Marshal(intent)
	if err != nil {
		t.Fatal(err)
	}
	return relay.Job{JobID: 77, Kind: relay.KindEndpointRenew, Attempt: 1, Payload: payload}
}

func renewTargetConfig(t *testing.T, certPath, keyPath string) json.RawMessage {
	t.Helper()
	payload, err := json.Marshal(map[string]string{"cert_path": certPath, "key_path": keyPath})
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// The request that leaves the host carries a public key and names, and nothing
// else. This is the whole epic, tested at the wire.
func TestTheRenewalRequestThatLeavesTheHostCarriesNoPrivateKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ch := &renewChannel{
		signErr: errors.New("refused"), // stop after the CSR; the wire bytes are the subject
	}
	ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
		Connector:         "nginx",
		Target:            "web01",
		SubjectCommonName: "api.example.test",
		SubjectDNSNames:   []string{"api.example.test"},
		TargetConfig:      renewTargetConfig(t, filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")),
	})}

	if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}

	if ch.signCalls != 1 {
		t.Fatalf("the agent made %d signing requests, want exactly 1", ch.signCalls)
	}
	if ch.redeemed != 0 {
		t.Errorf("the agent redeemed %d credentials for a renewal; a host-generated renewal has "+
			"no management reference in this file-based target, and redeeming would request material "+
			"the control plane deliberately does not hold", ch.redeemed)
	}
	for _, csr := range ch.signed {
		for _, marker := range [][]byte{
			[]byte("PRIVATE KEY"),
			[]byte("-----BEGIN EC PRIVATE KEY-----"),
			[]byte("-----BEGIN RSA PRIVATE KEY-----"),
		} {
			if bytes.Contains(csr, marker) {
				t.Errorf("the request sent up contains %q; the only thing that may leave this host "+
					"is a public request", marker)
			}
		}
		if len(csr) == 0 {
			t.Error("an empty request was sent up")
		}
	}
}

// A signing refusal is reported as a failure, and nothing is installed.
//
// The distinction matters: an agent that wrote a half-finished file after a
// refused signature would leave the endpoint serving a certificate and a key
// that do not match, which is worse than not renewing at all.
func TestARefusedSignatureInstallsNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "c.pem")
	keyPath := filepath.Join(dir, "k.pem")
	ch := &renewChannel{signErr: errors.New("refused")}
	ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
		Connector:         "nginx",
		Target:            "web01",
		SubjectCommonName: "api.example.test",
		TargetConfig:      renewTargetConfig(t, certPath, keyPath),
	})}

	executed, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60)
	if err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}
	if executed != 0 {
		t.Errorf("executed = %d, want 0: a renewal whose signature was refused executed nothing", executed)
	}
	for _, path := range []string{certPath, keyPath} {
		if _, statErr := os.Stat(path); statErr == nil {
			t.Errorf("%s was written despite the signature being refused; a key on disk with no "+
				"matching certificate is worse than an unrenewed endpoint", path)
		}
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed {
		t.Fatalf("reports = %+v, want one failed report", ch.reports)
	}
}

func TestUnavailableHostManagementCredentialRefusesBeforeSigningOrWriting(t *testing.T) {
	for _, mode := range []string{"unavailable", "missing", "subject-key-in-response"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ch := &renewChannel{}
			if mode == "unavailable" {
				ch.redeemErr = errors.New("custody unavailable")
			}
			if mode == "subject-key-in-response" {
				ch.material = map[string][]byte{"credential.key_pem": []byte("unexpected key")}
			}
			ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
				Connector: "java-keystore", Target: "java", SubjectCommonName: "java.example.test",
				CredentialRefs: []string{"secret://store-password"},
			})}
			executed, err := relay.RunOnceWithHost(t.Context(), ch, http.DefaultClient, connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 1, 60)
			if err != nil || executed != 0 || ch.signCalls != 0 || ch.redeemed != 1 {
				t.Fatalf("executed=%d signCalls=%d redeemed=%d err=%v", executed, ch.signCalls, ch.redeemed, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("credential refusal changed the host directory")
			}
			if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed {
				t.Fatal("credential refusal was not reported")
			}
		})
	}
}

func TestJavaRenewalChecksReloadAuthorityAndPasswordBeforeSigning(t *testing.T) {
	for _, mode := range []string{"missing-action", "wrong-arguments", "unsafe-password", "approved"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			password := []byte("qa-only-password")
			if mode == "unsafe-password" {
				password = []byte("pássword")
			}
			ch := &renewChannel{signErr: errors.New("stop after proving public CSR reached signer")}
			ch.material = map[string][]byte{"secret://store-password": password}
			config, err := json.Marshal(map[string]string{"keystore_path": filepath.Join(dir, "server.p12"), "keystore_password_ref": "secret://store-password", "alias": "payments", "format": "pkcs12", "reload_action": "tomcat-payments"})
			if err != nil {
				t.Fatal(err)
			}
			ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{Connector: "java-keystore", Target: "java", SubjectCommonName: "java.example.test", CredentialRefs: []string{"secret://store-password"}, TargetConfig: config})}
			profile := connector.LocalOpsConfig{AllowedRoots: []string{dir}}
			if mode != "missing-action" {
				executable, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				profile.Actions = []connector.LocalAction{{LogicalName: "tomcat-payments", LogicalArgs: []string{}, Command: executable}}
				if mode == "wrong-arguments" {
					profile.Actions[0].LogicalArgs = []string{"unexpected"}
				}
			}
			_, err = relay.RunOnceWithHost(t.Context(), ch, http.DefaultClient, profile, 1, 60)
			wantCalls := 0
			if mode == "approved" {
				wantCalls = 1
			}
			if err != nil || ch.signCalls != wantCalls || ch.redeemed != 1 {
				t.Fatalf("signCalls=%d redeemed=%d err=%v", ch.signCalls, ch.redeemed, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 0 {
				t.Fatal("pre-signing validation changed the host directory")
			}
		})
	}
}

// A channel that cannot sign refuses BEFORE generating a key.
//
// A key generated for a certificate that can never be requested is pure
// liability: material in memory with no consumer and no purpose.
func TestAChannelThatCannotSignRefusesTheWork(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// A plain fakeChannel implements Channel but not CSRSigner.
	ch := &fakeChannel{jobs: []relay.Job{renewJob(t, relay.DeployIntent{
		Connector:         "nginx",
		Target:            "web01",
		SubjectCommonName: "api.example.test",
	})}}
	executed, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60)
	if err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}
	if executed != 0 {
		t.Errorf("executed = %d, want 0", executed)
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed {
		t.Fatalf("reports = %+v, want one failed report", ch.reports)
	}
	if ch.redeemed != 0 {
		t.Errorf("the agent redeemed %d credentials for work it cannot perform", ch.redeemed)
	}
}

// A renewal intent naming no subject is refused rather than certified as
// something the control plane picked.
func TestARenewalNamingNoSubjectIsRefused(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ch := &renewChannel{}
	ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{Connector: "nginx", Target: "web01"})}
	if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}
	if ch.signCalls != 0 {
		t.Errorf("a subject-less renewal reached the signing call %d times", ch.signCalls)
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed {
		t.Fatalf("reports = %+v, want one failed report", ch.reports)
	}
}

// A NETWORK-vantage connector cannot take renewal work.
//
// Not a policy preference. A relay generating a key for an appliance it merely
// reaches would rebuild the exact custody hop this epic removes, with one more
// machine in the chain rather than one fewer.
func TestARelayVantageConnectorCannotTakeRenewalWork(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ch := &renewChannel{}
	ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
		Connector:         "f5",
		Target:            "vip01",
		SubjectCommonName: "api.example.test",
	})}
	if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}
	if ch.signCalls != 0 {
		t.Errorf("an appliance connector reached the signing call %d times; host-generated "+
			"renewal is host-only by construction", ch.signCalls)
	}
}

// The agent cannot check a composite certificate that a service serves. Without a program that can,
// nothing on the host changes.
func TestPQCHostRefusesMissingNativeProbeBeforeChangingFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ch := &renewChannel{}
	ch.jobs = []relay.Job{renewJob(t, relay.DeployIntent{
		Connector: "apache", Target: "lab", TargetID: "target-a",
		SubjectCommonName: "apache.example.test", SubjectKeyAlgorithm: string(crypto.CompositeMLDSA65ECDSAP256),
		PQCRunID: "run-a", PQCAssetID: "asset-a", PQCPredecessorFingerprint: "predecessor",
		TargetConfig: renewTargetConfig(t, filepath.Join(dir, "apache.crt"), filepath.Join(dir, "apache.key")),
	})}
	if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
		connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
		t.Fatalf("RunOnceWithHost: %v", err)
	}
	if ch.signCalls != 0 || ch.redeemed != 0 {
		t.Fatalf("missing PQC readback crossed custody boundary: signed=%d redeemed=%d", ch.signCalls, ch.redeemed)
	}
	if len(ch.reports) != 1 || ch.reports[0].outcome != relay.OutcomeFailed ||
		!strings.Contains(ch.reports[0].detail, "tls_probe_openssl") {
		t.Fatalf("missing native probe was not explained before deployment: %+v", ch.reports)
	}
	if _, err := os.Stat(filepath.Join(dir, "apache.crt")); !os.IsNotExist(err) {
		t.Fatalf("PQC target changed without a native readback: %v", err)
	}
}

// The renewal kind is claimed and censused as shipped.
func TestRenewalIsClaimedAndCensusedAsShipped(t *testing.T) {
	t.Parallel()
	found := false
	for _, kind := range relay.ClaimableKinds() {
		if kind == relay.KindEndpointRenew {
			found = true
		}
	}
	if !found {
		t.Error("the renewal kind is not claimed, so no agent would ever be handed one")
	}
	shipped := false
	for _, k := range relay.ShippedJobKinds() {
		if k.Kind == relay.KindEndpointRenew {
			shipped = true
			if len(k.Connectors) == 0 {
				t.Error("the renewal kind advertises no connectors, so it executes nothing")
			}
		}
	}
	if !shipped {
		t.Error("the renewal kind is claimed but absent from the shipped census; C1a's rule is " +
			"that a claimed kind must be one this build can execute end to end")
	}
}

func TestEveryHostRenewalConnectorHasCompleteTruthfulCustodyAUD25(t *testing.T) {
	t.Parallel()
	for _, connectorName := range relay.HostConnectorKinds() {
		record, err := relay.HostRenewCustody(connectorName, "", "host-agent-7")
		if err != nil {
			t.Errorf("HostRenewCustody(%q): %v", connectorName, err)
			continue
		}
		if !record.Complete() || record.Origin != custody.OriginHostAgent || record.GeneratedBy != "host-agent-7" {
			t.Errorf("HostRenewCustody(%q) = %+v", connectorName, record)
		}
		switch connectorName {
		case "iis":
			if record.Storage != custody.StorageOSStore || record.Exportable != custody.NonExportable {
				t.Errorf("IIS custody = %+v", record)
			}
		case "envoy":
			if record.Storage != custody.StorageService || record.Exportable != custody.Exportable {
				t.Errorf("Envoy SDS custody = %+v", record)
			}
		case "k8s_secret":
			if record.Storage != custody.StorageKubernetesSecret || record.Exportable != custody.Exportable {
				t.Errorf("Kubernetes Secret custody = %+v", record)
			}
		default:
			if record.Storage != custody.StorageFile || record.Exportable != custody.Exportable {
				t.Errorf("file connector %q custody = %+v", connectorName, record)
			}
		}
	}
}

// The agent reads a listener with an ML-DSA certificate itself, so no parameter set needs a program
// of its own on the host, in a migration or wherever a listener is to be verified. A composite
// certificate still needs the native readback before files change (A37).
func TestPQCHostNeedsNativeProbeOnlyForComposites(t *testing.T) {
	t.Parallel()
	migration := relay.DeployIntent{PQCRunID: "run-a", PQCAssetID: "asset-a", PQCPredecessorFingerprint: "predecessor"}
	binding := relay.DeployIntent{VerifyAddress: "127.0.0.1:9", VerifyServerName: "apache.example.test"}
	for algorithm, intent := range map[string]relay.DeployIntent{
		"ML-DSA-44": migration, "ML-DSA-87": migration, "ML-DSA-65": binding, string(crypto.CompositeMLDSA65ECDSAP256): binding,
	} {
		dir := t.TempDir()
		ch := &renewChannel{}
		intent.Connector, intent.Target, intent.TargetID = "apache", "lab", "target-a"
		intent.SubjectCommonName, intent.SubjectKeyAlgorithm = "apache.example.test", algorithm
		intent.TargetConfig = renewTargetConfig(t, filepath.Join(dir, "apache.crt"), filepath.Join(dir, "apache.key"))
		ch.jobs = []relay.Job{renewJob(t, intent)}
		if _, err := relay.RunOnceWithHost(context.Background(), ch, http.DefaultClient,
			connector.LocalOpsConfig{AllowedRoots: []string{dir}}, 4, 60); err != nil {
			t.Fatal(err)
		}
		refused := len(ch.reports) == 1 && strings.Contains(ch.reports[0].detail, "tls_probe_openssl")
		if want := crypto.IsComposite(crypto.Algorithm(algorithm)); refused != want || want && ch.signCalls != 0 {
			t.Fatalf("%s: refused for want of a native probe: %v, want %v; signed=%d reports=%+v", algorithm, refused, want, ch.signCalls, ch.reports)
		}
	}
}
