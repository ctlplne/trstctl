// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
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
	pid := sup.Pid()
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
	owned, err := os.FindProcess(pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owned.Release(); err != nil {
			t.Errorf("release the stopped signer process handle: %v", err)
		}
	})
	if err := owned.Kill(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for sup.Pid() == pid || sup.Pid() == 0 || sup.Client() == nil {
		if time.Now().After(deadline) {
			t.Fatal("a new signer did not become ready")
		}
		time.Sleep(25 * time.Millisecond)
	}
	reopened, err := sup.Client().SignerForDualControlHandle(t.Context(), handle, signing.PurposeCodeSign, h.authz)
	if err != nil {
		t.Fatal(err)
	}
	if sup.Restarts() != 1 || !bytes.Equal(before, sign(reopened)) {
		t.Fatal("the replacement signer did not return the exact journaled signature")
	}
}
