// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

const (
	approvalTenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"
	otherTenant    = "0d9b6c1e-58a4-4a6d-b0a7-91b1f0e7c2aa"
)

func serveWithApprovers(t *testing.T, authz *crypto.SignAuthorizer, approvers signing.TenantApprovers) *signing.Client {
	t.Helper()
	dir, err := os.MkdirTemp("", "ta")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s.sock")
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	svc := signing.NewServer(signing.WithAuthorizer(authz), signing.WithTenantApprovers(approvers))
	go func() { served <- signing.ServeServerWithOptions(ctx, socket, svc, devServeOptions()) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Error("ServeServer did not return after cancel")
		}
	})
	return waitReady(t, socket)
}

// tenantApprover stands for the approver the tenant runs on its own side. It
// records what it was asked and can be told to refuse or to replay.
type tenantApprover struct {
	mu      sync.Mutex
	key     crypto.DigestSigner
	asked   []string
	refuse  bool
	replay  []byte
	lastOut []byte
}

func (a *tenantApprover) ApproveTenantSign(tenantID string, intent crypto.SignIntent) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.asked = append(a.asked, tenantID)
	if a.refuse {
		return nil, errors.New("the tenant's policy does not allow this certificate")
	}
	if a.replay != nil {
		return a.replay, nil
	}
	out, err := crypto.SignTenantSignApproval(a.key, tenantID, intent, time.Now().Add(time.Minute))
	a.lastOut = out
	return out, err
}

func newTenantApprover(t *testing.T) *tenantApprover {
	t.Helper()
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return &tenantApprover{key: key}
}

func digestOf(t *testing.T, text string) []byte {
	t.Helper()
	d, err := crypto.Digest(crypto.SHA256, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A CA key sealed to a tenant with a pinned approver signs only when the
// tenant's own approver approved that exact object. The operator's
// dual-control token, which the control plane can obtain, is not enough.
func TestTenantOwnedCAKeySignsOnlyWithTheTenantsApproval(t *testing.T) {
	authz := dualControlAuthorizer(t)
	approver := newTenantApprover(t)
	client := serveWithApprovers(t, authz, signing.TenantApprovers{approvalTenant: {approver.key.Public()}})
	defer func() { _ = client.Close() }()
	ctx := context.Background()

	ca, err := client.GenerateOwnedDualControlCAKeyHandle(ctx, approvalTenant, crypto.ECDSAP256, "tenant-ca-approved", authz)
	if err != nil {
		t.Fatal(err)
	}
	opts := crypto.SignOptions{Hash: crypto.SHA256}

	// No provider: the operator holds a valid dual-control token and nothing else.
	if _, err := ca.SignDigest(digestOf(t, "leaf one"), opts); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("signature without the tenant's approval: err = %v, want PermissionDenied", err)
	}

	client.SetTenantApprovalProvider(approver)
	digest := digestOf(t, "leaf one")
	sig, err := ca.SignDigest(digest, opts)
	if err != nil {
		t.Fatalf("signature with the tenant's approval: %v", err)
	}
	if err := crypto.VerifyDigest(ca.Public(), digest, sig, opts); err != nil {
		t.Fatalf("approved signature does not verify: %v", err)
	}
	if len(approver.asked) != 1 || approver.asked[0] != approvalTenant {
		t.Fatalf("approver was asked %v, want one request for the owning tenant", approver.asked)
	}

	// The approval is for one signature of one object.
	approver.replay = approver.lastOut
	if _, err := ca.SignDigest(digest, opts); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("second use of one approval: err = %v, want PermissionDenied", err)
	}
	if _, err := ca.SignDigest(digestOf(t, "leaf two"), opts); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("approval moved to another object: err = %v, want PermissionDenied", err)
	}
	approver.replay = nil

	// A refusal by the tenant stops the signature before it reaches the signer.
	approver.refuse = true
	if _, err := ca.SignDigest(digestOf(t, "leaf three"), opts); err == nil {
		t.Fatal("signature succeeded after the tenant's approver refused")
	}
	approver.refuse = false

	// A signer reloaded by handle alone still learns the requirement.
	reloaded, err := client.SignerForDualControlHandle(ctx, "tenant-ca-approved", signing.PurposeCASign, authz)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reloaded.SignDigest(digestOf(t, "leaf four"), opts); err != nil {
		t.Fatalf("reloaded signer with the tenant's approval: %v", err)
	}
}

// An approval signed by a key the signer does not pin for the tenant is
// refused, and a tenant with no pinned approver is unaffected.
func TestTenantApprovalIsPinnedPerTenant(t *testing.T) {
	authz := dualControlAuthorizer(t)
	approver, stranger := newTenantApprover(t), newTenantApprover(t)
	client := serveWithApprovers(t, authz, signing.TenantApprovers{approvalTenant: {approver.key.Public()}})
	defer func() { _ = client.Close() }()
	ctx := context.Background()
	opts := crypto.SignOptions{Hash: crypto.SHA256}

	bound, err := client.GenerateOwnedDualControlCAKeyHandle(ctx, approvalTenant, crypto.ECDSAP256, "tenant-ca-bound", authz)
	if err != nil {
		t.Fatal(err)
	}
	free, err := client.GenerateOwnedDualControlCAKeyHandle(ctx, otherTenant, crypto.ECDSAP256, "tenant-ca-free", authz)
	if err != nil {
		t.Fatal(err)
	}

	client.SetTenantApprovalProvider(stranger)
	if _, err := bound.SignDigest(digestOf(t, "leaf"), opts); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("approval from an unpinned key: err = %v, want PermissionDenied", err)
	}
	if _, err := free.SignDigest(digestOf(t, "leaf"), opts); err != nil {
		t.Fatalf("tenant with no pinned approver: %v", err)
	}
	if len(stranger.asked) != 1 {
		t.Fatalf("approver asked %d times, want only for the bound tenant", len(stranger.asked))
	}
}

func TestLoadTenantApproversRefusesAnythingButTenantPEMFiles(t *testing.T) {
	approver := newTenantApprover(t)
	pemBytes := crypto.MarshalPublicKeyPEM(approver.key.Public().DER)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, approvalTenant+".pem"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := signing.LoadTenantApprovers(dir)
	if err != nil || len(got[approvalTenant]) != 1 {
		t.Fatalf("LoadTenantApprovers = %v, %v", got, err)
	}

	for name, body := range map[string][]byte{
		"not-a-tenant.pem":   pemBytes,
		otherTenant + ".txt": pemBytes,
		otherTenant + ".pem": []byte("not a key"),
		"README":             []byte("notes"),
	} {
		bad := t.TempDir()
		if err := os.WriteFile(filepath.Join(bad, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := signing.LoadTenantApprovers(bad); err == nil {
			t.Errorf("LoadTenantApprovers accepted a directory holding %q", name)
		}
	}
}

// Every certificate a tenant-approved CA key signs leaves a receipt in the
// signer: the tenant's approval of that exact certificate. A certificate the
// same key would sign without an approval gets none.
func TestTenantApprovedCertificateLeavesAReceipt(t *testing.T) {
	authz := dualControlAuthorizer(t)
	approver := newTenantApprover(t)
	approvers := []crypto.PublicKey{approver.key.Public()}
	client := serveWithApprovers(t, authz, signing.TenantApprovers{approvalTenant: approvers})
	defer func() { _ = client.Close() }()
	client.SetTenantApprovalProvider(approver)
	ctx := context.Background()

	ca, err := client.GenerateOwnedDualControlCAKeyHandle(ctx, approvalTenant, crypto.ECDSAP256, "tenant-ca-receipts", authz)
	if err != nil {
		t.Fatal(err)
	}
	caDER, err := crypto.SelfSignedCACert(ca, "tenant root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer leafKey.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "db.corp.example.test"}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM, err := crypto.SignServerCertFromCSR(caDER, ca, csr, []string{"db.corp.example.test"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	digest, err := crypto.CertificateSignedDigest(leafPEM)
	if err != nil {
		t.Fatal(err)
	}
	receipt, found, err := client.TenantSignReceipt(ctx, approvalTenant, digest)
	if err != nil || !found {
		t.Fatalf("receipt for an approved certificate: found=%v err=%v", found, err)
	}
	if err := crypto.VerifyTenantSignReceipt(approvers, approvalTenant, leafPEM, receipt); err != nil {
		t.Fatalf("the signer's receipt does not prove the tenant's approval: %v", err)
	}
	if _, found, err := client.TenantSignReceipt(ctx, otherTenant, digest); err != nil || found {
		t.Fatalf("another tenant's receipt lookup: found=%v err=%v", found, err)
	}
	if _, found, err := client.TenantSignReceipt(ctx, approvalTenant, digestOf(t, "never signed")); err != nil || found {
		t.Fatalf("receipt for a digest never signed: found=%v err=%v", found, err)
	}
}
