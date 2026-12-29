// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

// Re-run the normal wire assertions against a shipped signer, in addition to
// their instrumented server runs. Enrollment, renewal, issue and revoke must
// work when the signing keys can only be reached over the socket.
func TestServedWorkflowsWithShippedSigner(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	t.Run("issue and revoke first certificate", TestServedEvalFirstCertificateRevokesWithBlankTenancy)
	t.Run("agent channel and renewal", TestServedAgentChannelEndToEnd)
	t.Run("reject revoked and offboarded agents", TestServedHTTPRenewalRefusesRevokedAndOffboardedAgents)
	t.Run("caller-held CSR and exact replay", TestServedFirstLeafResultIsExactPendingIdempotentAndReplayable)
	t.Run("issuance read authority", TestServedFirstLeafResultRequiresExactTenantIdentityAndReadAuthority)
	t.Run("legacy and caller-held custody", TestServedPKISecretCSRFirstAndLegacyEvidence)
	t.Run("connector and dynamic secret rotation", TestServedSecretRotationCoversConnectorAndDynamicBackendsTRACE008)
	t.Run("scheduled rotation recovery", TestServedScheduledConnectorRotationOutboxSurvivesRestart)
}

func TestServedAuthorityWorkflowsWithShippedSigner(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	t.Run("root and leaf ceremony", TestServedCAHierarchyCeremonyAndLeafIssuance)
	t.Run("managed leaf approval", TestServedManagedCALeafConsumesReviewedIssuanceAuthority)
	t.Run("offline root", TestServedCAHierarchyOfflineRootWorkflow)
	t.Run("external intermediate approval", TestServedCAHierarchySignsExternalIntermediateCSRRequiresCeremony)
	t.Run("imported signer-backed chain", TestServedCAHierarchyImportsExistingSignerBackedChain)
	t.Run("rotation", TestServedCARotationWithoutDowntimeCAPCA03)
	t.Run("rekey", TestServedCARekeyCAPCA06)
	t.Run("signed revocation readback", TestServedRevocationHealthSchedulesRelayAndProjectsSignedCRLOCSPAUD38)
}

func TestServedEnrollmentProtocolsWithShippedSigner(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	t.Run("ACME issuance", TestServedACMEEndToEnd)
	t.Run("ACME restart", TestServedACMEStateRebuildsAfterServerRestart)
	t.Run("ACME external account binding", TestServedACMEExternalAccountBindingCAPISS04)
	t.Run("EST issuance", TestServedESTEndToEnd)
	t.Run("SCEP issuance", TestServedSCEPEndToEnd)
	t.Run("SSH issuance", TestServedSSHEndToEnd)
}

func startServedSignerChild(t *testing.T, dir string) (SignerProvider, *crypto.SignAuthorizer) {
	t.Helper()
	binary := filepath.Join(dir, "trstctl-signer")
	buildShippedSigner(t, binary)
	socket, cleanup, err := childSignerSocket("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	authFile := filepath.Join(dir, "sign-auth.bin")
	authz, err := signing.LoadOrCreateAuthorizer(authFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(authz.Destroy)
	args := []string{"--keystore", filepath.Join(dir, "signer-keys"), "--kek", filepath.Join(dir, "signer-kek.bin"), "--auth-secret", authFile}
	if runtime.GOOS != "linux" {
		args = append(args, "--allow-insecure-dev-nonlinux")
	}
	sup, err := signing.Supervise(context.Background(), binary, socket, args...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sup.Close)
	return sup, authz
}

// Lose the signer process after a successful sign, while its caller has kept
// the original operation ID. The replacement must reopen the same journal.
func TestServedSignerChildReplaysItsOwnJournalAfterCrash(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	h := newServedHarness(t, config.Protocols{})
	sup, ok := h.signer.(*signing.Supervisor)
	if !ok || sup.Pid() <= 0 || sup.Pid() == os.Getpid() {
		t.Fatal("served signing must use a supervised child process")
	}
	const handle = "served-child-crash-proof"
	key, err := sup.Client().GenerateDualControlKeyHandle(t.Context(), crypto.ECDSAP256, handle,
		[]signing.KeyPurpose{signing.PurposeCodeSign}, signing.PurposeCodeSign, h.authz)
	if err != nil {
		t.Fatal(err)
	}
	digest := crypto.SHA256Sum([]byte("served signer crash recovery"))
	sign := func(key *signing.RemoteSigner) []byte {
		t.Helper()
		signature, err := key.SignDigestForOperation("same-operation", digest, crypto.SignOptions{Hash: crypto.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		return signature
	}
	before := sign(key)
	restartServedSigner(t, sup)
	reopened, err := sup.Client().SignerForDualControlHandle(t.Context(), handle, signing.PurposeCodeSign, h.authz)
	if err != nil {
		t.Fatal(err)
	}
	if sup.Restarts() != 1 || !bytes.Equal(before, sign(reopened)) {
		t.Fatal("the replacement signer did not return the exact journaled signature")
	}
	// The caller that bound the key before the crash does not bind it again.
	if !bytes.Equal(before, sign(key)) {
		t.Fatal("the key bound before the restart did not return the journaled signature")
	}
}

// restartServedSigner kills the supervised signer child and waits for its
// replacement.
func restartServedSigner(t *testing.T, sup *signing.Supervisor) {
	t.Helper()
	pid := sup.Pid()
	owned, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := owned.Release(); err != nil {
			t.Errorf("release the stopped signer process handle: %v", err)
		}
	}()
	if err := owned.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for sup.Pid() == pid || sup.Pid() == 0 || sup.Client() == nil {
		if time.Now().After(deadline) {
			t.Fatal("a new signer did not become ready")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// servedPrivateRoot runs the ceremony for a private root CA that may issue for
// domain, and returns it with a token that may issue from it.
func servedPrivateRoot(t *testing.T, h *servedHarness, domain string) (servedCAAuthority, string) {
	t.Helper()
	scopes := []string{"issuers:write", "issuers:read", "certs:issue", "certs:read"}
	operator := seedServedAPIToken(t, t.Context(), h.store, h.tenant, "ca-operator", scopes)
	spec := map[string]any{
		"common_name": "Private root for " + domain, "max_path_len": 0, "ttl_seconds": int64((365 * 24 * time.Hour).Seconds()),
		"permitted_dns_domains": []string{domain}, "extended_key_usages": []string{"serverAuth"},
		"signature_algorithm": "ecdsa-p256",
	}
	ceremony := createCACeremony(t, h, operator, "create_root", "", spec, 2, "private-root-ceremony")
	for i, custodian := range []string{"custodian-one", "custodian-two"} {
		token := seedServedAPIToken(t, t.Context(), h.store, h.tenant, custodian, scopes)
		approveCACeremony(t, h, token, ceremony.ID, i+1, "private-root-approval-"+custodian)
	}
	return createRootCA(t, h, operator, ceremony.ID, spec, "private-root"), operator
}

// The control plane binds each signing key once and holds it: every private CA
// it has issued from, the built-in issuing CA and the agent CA. The signer is a
// separate process that can stop and be restarted at any time, so all of them
// must sign through its replacement. Before this, they kept the first child's
// closed connection: readiness was green while every private CA refused to
// issue until the control plane itself was restarted.
func TestServedIssuanceContinuesAfterASignerRestart(t *testing.T) {
	t.Setenv("TRSTCTL_TEST_SIGNER_PROCESS", "1")
	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	registerServedTenant(t, h, "Signer restart tenant")
	sup, ok := h.signer.(*signing.Supervisor)
	if !ok {
		t.Fatal("served signing must use a supervised child process")
	}
	root, operator := servedPrivateRoot(t, h, "svc.example.test")
	issue := func(name string) {
		t.Helper()
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name}}, key)
		if err != nil {
			t.Fatal(err)
		}
		code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ca/authorities/"+root.ID+"/issue", operator, "issue-"+name, map[string]any{
			"csr_pem":     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
			"ttl_seconds": int64((24 * time.Hour).Seconds()),
		})
		if code != http.StatusCreated {
			t.Fatalf("issue %s from the private CA = %d %s, want 201", name, code, body)
		}
	}
	signs := func(when string) {
		t.Helper()
		digest := crypto.SHA256Sum([]byte(when))
		for name, signer := range map[string]crypto.DigestSigner{"issuing CA": h.srv.caSigner, "agent CA": h.srv.agentCASigner} {
			if signer == nil {
				t.Fatalf("the %s has no bound signer", name)
			}
			if _, err := signer.SignDigest(digest, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
				t.Errorf("%s: the %s could not sign: %v", when, name, err)
			}
		}
	}
	// A dual-control key needs the lifecycle authorization the control plane
	// installed at startup; losing it with the first child would refuse this.
	disposable, err := sup.Client().GenerateDualControlKeyHandle(t.Context(), crypto.ECDSAP256, "restart-disposable",
		[]signing.KeyPurpose{signing.PurposeCodeSign}, signing.PurposeCodeSign, h.authz)
	if err != nil {
		t.Fatal(err)
	}

	issue("before.svc.example.test")
	signs("before the restart")
	restartServedSigner(t, sup)
	issue("after.svc.example.test")
	signs("after the restart")
	restartServedSigner(t, sup)
	issue("again.svc.example.test")
	signs("after a second restart")
	if err := disposable.Destroy(t.Context()); err != nil {
		t.Errorf("destroy a dual-control key after the restarts: %v", err)
	}
	if got := sup.Restarts(); got != 2 {
		t.Errorf("signer restarts = %d, want 2", got)
	}
}
