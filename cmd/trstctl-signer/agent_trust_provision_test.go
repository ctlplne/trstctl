// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agentid/delegation"
	"trstctl.com/trstctl/internal/crypto"
)

func TestCR297OperatorProvisionsExactSignerLocalTrust(t *testing.T) {
	floor := filepath.Join(t.TempDir(), "signer-floor")
	publicDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	write := func(binding agentTrustBinding) string {
		t.Helper()
		raw, err := json.Marshal(binding)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "binding.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for _, binding := range []agentTrustBinding{
		{Kind: "root_anchor", TenantID: "tenant-a", KeyID: "root-a", AuthRef: "fido2:operator", PublicKeyPEM: string(crypto.MarshalPublicKeyPEM(publicDER))},
		{Kind: "attestor", TenantID: "tenant-a", KeyID: "attestor-a", Method: "tpm", PublicKeyPEM: string(crypto.MarshalPublicKeyPEM(publicDER))},
		{Kind: "reachability_key", KeyID: "reach-a", PublicKeyPEM: string(crypto.MarshalPublicKeyPEM(publicDER))},
	} {
		path := write(binding)
		for retry := 0; retry < 2; retry++ {
			if err := runAgentTrustProvision(path, floor); err != nil {
				t.Fatalf("%s operator provision retry %d: %v", binding.Kind, retry, err)
			}
		}
		binding.PublicKeyPEM = string(crypto.MarshalPublicKeyPEM(otherDER))
		if err := runAgentTrustProvision(write(binding), floor); err == nil {
			t.Fatalf("%s changed first writer was accepted", binding.Kind)
		}
	}
	ctx := context.Background()
	rootDER, authRef, err := delegation.NewDurableAnchorStore(floor).ReadAgentRootAnchor(ctx, "tenant-a", "root-a")
	if err != nil || !bytes.Equal(rootDER, publicDER) || authRef != "fido2:operator" {
		t.Fatalf("root readback: auth=%q err=%v", authRef, err)
	}
	attestorDER, method, err := delegation.NewDurableAttestationTrustStore(floor).ReadAgentAttestor(ctx, "tenant-a", "attestor-a")
	if err != nil || !bytes.Equal(attestorDER, publicDER) || method != "tpm" {
		t.Fatalf("attestor readback: method=%q err=%v", method, err)
	}
	reachDER, err := delegation.NewDurableReachabilityTrustStore(floor).ReadVerdictSigner(ctx, "reach-a")
	if err != nil || !bytes.Equal(reachDER, publicDER) {
		t.Fatalf("reachability readback: err=%v", err)
	}
	if err := runAgentTrustProvision(write(agentTrustBinding{Kind: "root_anchor", TenantID: "tenant-a", KeyID: "root-b", Method: "tpm", PublicKeyPEM: string(crypto.MarshalPublicKeyPEM(publicDER))}), floor); err == nil {
		t.Fatal("invalid mixed-kind trust binding was accepted")
	}
}

// TestAutoTrustHostileBindingsAreRejectedBySignerOneShot pins the signer-side
// validation the single binary's first-boot step relies on. The control plane
// only builds a public binding and runs this one-shot; the signer binary is what
// accepts or refuses it, and nothing is written for a refused binding.
func TestAutoTrustHostileBindingsAreRejectedBySignerOneShot(t *testing.T) {
	publicDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	goodPEM := string(crypto.MarshalPublicKeyPEM(publicDER))
	dir := t.TempDir()
	write := func(raw string) string {
		t.Helper()
		path := filepath.Join(dir, "binding-"+filepath.Base(t.Name())+"-"+crypto.SHA256Hex([]byte(raw))[:8]+".json")
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	quote := func(v string) string { raw, _ := json.Marshal(v); return string(raw) }
	floor := filepath.Join(t.TempDir(), "signer-floor")
	cases := map[string]string{
		"traversal key id":    `{"kind":"reachability_key","key_id":"../escape","public_key_pem":` + quote(goodPEM) + `}`,
		"slash in key id":     `{"kind":"reachability_key","key_id":"a/b","public_key_pem":` + quote(goodPEM) + `}`,
		"padded key id":       `{"kind":"reachability_key","key_id":" reach","public_key_pem":` + quote(goodPEM) + `}`,
		"empty key id":        `{"kind":"reachability_key","key_id":"","public_key_pem":` + quote(goodPEM) + `}`,
		"not a public key":    `{"kind":"reachability_key","key_id":"reach-x","public_key_pem":"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"}`,
		"no key":              `{"kind":"reachability_key","key_id":"reach-x"}`,
		"tenant on reach key": `{"kind":"reachability_key","tenant_id":"t","key_id":"reach-x","public_key_pem":` + quote(goodPEM) + `}`,
		"unknown kind":        `{"kind":"signer_root","key_id":"reach-x","public_key_pem":` + quote(goodPEM) + `}`,
		"unknown field":       `{"kind":"reachability_key","key_id":"reach-x","public_key_pem":` + quote(goodPEM) + `,"path":"/etc"}`,
		"trailing data":       `{"kind":"reachability_key","key_id":"reach-x","public_key_pem":` + quote(goodPEM) + `} {}`,
		"not json":            `reach-x`,
	}
	for name, raw := range cases {
		if err := runAgentTrustProvision(write(raw), floor); err == nil {
			t.Errorf("%s: hostile binding was accepted", name)
		}
	}
	if err := runAgentTrustProvision(dir, floor); err == nil {
		t.Error("a directory was accepted as a binding file")
	}
	if err := runAgentTrustProvision(filepath.Join(dir, "absent.json"), floor); err == nil {
		t.Error("a missing binding file was accepted")
	}
	if err := runAgentTrustProvision(write(`{"kind":"reachability_key","key_id":"reach-x","public_key_pem":`+quote(goodPEM)+`}`), ""); err == nil {
		t.Error("an empty keystore was accepted")
	}
	if entries, err := os.ReadDir(floor); err == nil {
		for _, entry := range entries {
			sub, _ := os.ReadDir(filepath.Join(floor, entry.Name()))
			if len(sub) != 0 {
				t.Errorf("a refused binding left trust behind: %s/%v", entry.Name(), sub)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(floor), "escape.der")); err == nil {
		t.Error("a traversal key id wrote outside the keystore")
	}
}

func TestVerdictPEMProvisionBuildsTheBindingInTheSigner(t *testing.T) {
	floor := filepath.Join(t.TempDir(), "signer-floor")
	publicDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	otherDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(t.TempDir(), "reachability-verdict-v1.pub")
	if err := os.WriteFile(pemPath, crypto.MarshalPublicKeyPEM(publicDER), 0o600); err != nil {
		t.Fatal(err)
	}
	for retry := 0; retry < 2; retry++ {
		if err := runVerdictPEMProvision(pemPath, "agentid-reach-verdict", floor, 0); err != nil {
			t.Fatalf("provision retry %d: %v", retry, err)
		}
	}
	got, err := delegation.NewDurableReachabilityTrustStore(floor).ReadVerdictSigner(context.Background(), "agentid-reach-verdict")
	if err != nil || !bytes.Equal(got, publicDER) {
		t.Fatalf("readback: %v", err)
	}
	// A different key for the same ID is refused (first writer wins), garbage and
	// missing inputs are refused, and no new trust file appears.
	if err := os.WriteFile(pemPath, crypto.MarshalPublicKeyPEM(otherDER), 0o600); err != nil {
		t.Fatal(err)
	}
	// The refusal says what it means after a restore and what to do, and the trusted key stays.
	if err := runVerdictPEMProvision(pemPath, "agentid-reach-verdict", floor, 0); err == nil {
		t.Fatal("a changed key was accepted for an already bound ID")
	} else if !strings.Contains(err.Error(), "control-plane-keys") || !strings.Contains(err.Error(), "agentid-reach-verdict.der") {
		t.Fatalf("a changed key was refused without saying what to do: %v", err)
	}
	if kept, err := delegation.NewDurableReachabilityTrustStore(floor).ReadVerdictSigner(context.Background(), "agentid-reach-verdict"); err != nil || !bytes.Equal(kept, publicDER) {
		t.Fatalf("the refused key replaced the trusted one: %v", err)
	}
	for name, content := range map[string]string{"garbage": "not a pem", "private key": "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", "empty": ""} {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := runVerdictPEMProvision(path, "other-id", floor, 0); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	for _, id := range []string{"", " padded", "../escape", "a/b"} {
		if err := runVerdictPEMProvision(pemPath, id, floor, 0); err == nil {
			t.Fatalf("key id %q was accepted", id)
		}
	}
	if err := runVerdictPEMProvision(filepath.Join(t.TempDir(), "absent.pub"), "x", floor, 0); err == nil {
		t.Fatal("a missing file without a wait was accepted")
	}
	if err := runVerdictPEMProvision(pemPath, "x", floor, time.Hour); err == nil {
		t.Fatal("an excessive wait was accepted")
	}
}

func TestVerdictPEMProvisionWaitsForTheControlPlaneExport(t *testing.T) {
	floor := filepath.Join(t.TempDir(), "signer-floor")
	publicDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pemPath := filepath.Join(t.TempDir(), "reachability-verdict-v1.pub")
	go func() {
		time.Sleep(1200 * time.Millisecond)
		_ = os.WriteFile(pemPath, crypto.MarshalPublicKeyPEM(publicDER), 0o600)
	}()
	if err := runVerdictPEMProvision(pemPath, "agentid-reach-verdict", floor, 30*time.Second); err != nil {
		t.Fatalf("did not pick up the exported key: %v", err)
	}
	slow := filepath.Join(t.TempDir(), "never.pub")
	start := time.Now()
	if err := runVerdictPEMProvision(slow, "k", floor, time.Second); err == nil || time.Since(start) < time.Second {
		t.Fatalf("the wait did not run out: %v after %s", err, time.Since(start))
	}
}

func TestVerdictPEMProvisionReadsStandardInput(t *testing.T) {
	floor := filepath.Join(t.TempDir(), "signer-floor")
	publicDER, _, err := crypto.GenerateEd25519KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(crypto.MarshalPublicKeyPEM(publicDER)); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	saved := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = saved; _ = r.Close() }()
	if err := runVerdictPEMProvision("-", "agentid-reach-verdict", floor, 0); err != nil {
		t.Fatalf("provision from stdin: %v", err)
	}
	got, err := delegation.NewDurableReachabilityTrustStore(floor).ReadVerdictSigner(context.Background(), "agentid-reach-verdict")
	if err != nil || !bytes.Equal(got, publicDER) {
		t.Fatalf("readback: %v", err)
	}
}
