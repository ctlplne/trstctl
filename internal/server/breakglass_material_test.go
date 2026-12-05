// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/signing"
)

func TestReadBreakglassVerifierMaterialRejectsTrailingPrivateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breakglass-ca.pem")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}})
	raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{4, 5, 6}})...)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPEMOrDERFile(path, "CERTIFICATE"); err == nil {
		t.Fatal("certificate plus trailing private-key PEM was accepted as verifier material")
	}
}

func TestOfflineBreakglassKitRequiresIndependentStartupPin(t *testing.T) {
	pubA, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x33}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	vault, err := signing.NewOfflineBreakglassVault(filepath.Join(dir, "vault"), wrapper)
	if err != nil {
		t.Fatal(err)
	}
	kit, err := vault.Provision(breakglass.OfflinePolicy{TenantID: "tenant-a", DeploymentID: "lab-a", Epoch: 1,
		Threshold: 2, MaxTTLSeconds: 900, PermittedDNSSuffixes: []string{"example.test"},
		Custodians: []breakglass.OfflineCustodian{{ID: "a", PublicKeyDER: pubA}, {ID: "b", PublicKeyDER: pubB}}}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(dir, "ca.der")
	pubPath := filepath.Join(dir, "public.der")
	if err := os.WriteFile(caPath, kit.CACertDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, kit.PublicKeyDER, 0o600); err != nil {
		t.Fatal(err)
	}
	kitPath := filepath.Join(dir, "vault", "offline-kit.json")
	kitBytes, err := os.ReadFile(kitPath) // #nosec G304 -- test-owned public kit under t.TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Breakglass: config.Breakglass{Enabled: true, TenantID: "tenant-a", DeploymentID: "lab-a", CACertFile: caPath,
		PublicKeyFile: pubPath, OfflineKitFile: kitPath, OfflineKitSHA256: crypto.SHA256Hex(kitBytes)}}
	_, _, loaded, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{})
	if err != nil || loaded == nil || loaded.Policy.DeploymentID != "lab-a" {
		t.Fatalf("pinned kit load: kit=%v err=%v", loaded != nil, err)
	}
	cfg.Breakglass.DeploymentID = "other-deployment"
	if _, _, _, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{}); err == nil {
		t.Fatal("accepted offline kit for another deployment")
	}
	cfg.Breakglass.DeploymentID = "lab-a"
	cfg.Breakglass.TenantID = "other-tenant"
	if _, _, _, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{}); err == nil {
		t.Fatal("accepted offline kit for another tenant")
	}
	cfg.Breakglass.TenantID = "tenant-a"
	cfg.Breakglass.OfflineKitSHA256 = crypto.SHA256Hex([]byte("wrong kit"))
	if _, _, _, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{}); err == nil {
		t.Fatal("accepted kit that differs from independent pin")
	}
}

func TestReadBreakglassVerifierMaterialAllowsWhitespaceAroundPEM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breakglass-ca.pem")
	want := []byte{1, 2, 3}
	raw := append([]byte("\n\t"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: want})...)
	raw = append(raw, '\r', '\n')
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readPEMOrDERFile(path, "CERTIFICATE")
	if err != nil {
		t.Fatalf("read PEM with surrounding whitespace: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded PEM = %x, want %x", got, want)
	}
}

func TestBreakglassVerifierMaterialPreservesDEREndingInWhitespace(t *testing.T) {
	caSigner, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caSigner.Destroy)
	ca, err := crypto.SelfSignedHierarchyCA(caSigner, crypto.HierarchyCAProfile{
		CommonName: "Whitespace DER Verifier CA", MaxPathLen: 1, TTL: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	caDER := append([]byte(nil), ca.CertificateDER...)
	caDER[len(caDER)-1] = ' ' // A signature octet may equal ASCII whitespace; the DER framing is unchanged.
	publicDER, err := crypto.PublicKeyDERFromCert(caDER)
	if err != nil {
		t.Fatalf("fixture must remain syntactically valid DER: %v", err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.der")
	publicPath := filepath.Join(dir, "public.der")
	if err := os.WriteFile(caPath, caDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, publicDER, 0o600); err != nil {
		t.Fatal(err)
	}
	gotCA, gotPublic, err := breakglassVerifierMaterialFromConfig(config.Breakglass{
		Enabled: true, CACertFile: caPath, PublicKeyFile: publicPath,
	})
	if err != nil {
		t.Fatalf("load valid DER ending in whitespace: %v", err)
	}
	if !bytes.Equal(gotCA, caDER) || !bytes.Equal(gotPublic, publicDER) {
		t.Fatal("break-glass verifier material mutated raw DER bytes")
	}
}

func TestBreakglassVerifierMaterialRequiresCertificatePublicKeyMatch(t *testing.T) {
	caSigner, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caSigner.Destroy)
	otherSigner, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherSigner.Destroy)
	ca, err := crypto.SelfSignedHierarchyCA(caSigner, crypto.HierarchyCAProfile{CommonName: "Verifier CA", MaxPathLen: 1, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	publicPath := filepath.Join(dir, "public.pem")
	if err := os.WriteFile(caPath, ca.CertificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, crypto.MarshalPublicKeyPEM(otherSigner.Public().DER), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := breakglassVerifierMaterialFromConfig(config.Breakglass{
		Enabled: true, CACertFile: caPath, PublicKeyFile: publicPath,
	}); err == nil {
		t.Fatal("reconciliation verifier accepted a public key unrelated to its CA certificate")
	}
	if err := os.WriteFile(publicPath, crypto.MarshalPublicKeyPEM(caSigner.Public().DER), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := breakglassVerifierMaterialFromConfig(config.Breakglass{
		Enabled: true, CACertFile: caPath, PublicKeyFile: publicPath,
	}); err != nil {
		t.Fatalf("matching reconciliation verifier material: %v", err)
	}
}

// C0432: a kit provisioned for an installation ID is refused on any other
// installation, whatever its configuration says.
func TestOfflineBreakglassKitNamedForAnInstallationStaysThere(t *testing.T) {
	pubA, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x34}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer wrapper.Destroy()
	dir := t.TempDir()
	vault, err := signing.NewOfflineBreakglassVault(filepath.Join(dir, "vault"), wrapper)
	if err != nil {
		t.Fatal(err)
	}
	const here, elsewhere = "tci-0123456789abcdef0123456789abcdef", "tci-fedcba9876543210fedcba9876543210"
	kit, err := vault.Provision(breakglass.OfflinePolicy{TenantID: "tenant-a", DeploymentID: here, Epoch: 1,
		Threshold: 2, MaxTTLSeconds: 900, PermittedDNSSuffixes: []string{"example.test"},
		Custodians: []breakglass.OfflineCustodian{{ID: "a", PublicKeyDER: pubA}, {ID: "b", PublicKeyDER: pubB}}}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPath, pubPath := filepath.Join(dir, "ca.der"), filepath.Join(dir, "public.der")
	if err := os.WriteFile(caPath, kit.CACertDER, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, kit.PublicKeyDER, 0o600); err != nil {
		t.Fatal(err)
	}
	kitPath := filepath.Join(dir, "vault", "offline-kit.json")
	kitBytes, err := os.ReadFile(kitPath) // #nosec G304 -- test-owned public kit under t.TempDir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Breakglass: config.Breakglass{Enabled: true, TenantID: "tenant-a", DeploymentID: here, CACertFile: caPath,
		PublicKeyFile: pubPath, OfflineKitFile: kitPath, OfflineKitSHA256: crypto.SHA256Hex(kitBytes)}}
	cfg.License.InstallID = elsewhere
	if _, _, _, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{}); err == nil {
		t.Fatal("accepted a kit named for another installation")
	}
	cfg.License.InstallID = here
	if _, _, loaded, _, err := runBreakglassConfig(context.Background(), cfg, nil, nil, runSigner{}); err != nil || loaded == nil {
		t.Fatalf("kit named for this installation: kit=%v err=%v", loaded != nil, err)
	}
}
