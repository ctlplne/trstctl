// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const approverTestTenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"

// tenantGatedCA stands for the whole path of one CA signature in zero-trust
// operator mode. The control plane (this type) shows the content to the
// tenant's approver tool; the signer's check of the answer is the pinned-key
// verification; only then does the CA key sign.
type tenantGatedCA struct {
	crypto.DigestSigner
	policyPath, keyPath, logPath string
	pinned                       []crypto.PublicKey
}

func (c tenantGatedCA) SignDigestOfMessage(message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	intent := crypto.SignIntent{KeyHandle: "tenant-ca", Purpose: 1, Hash: opts.Hash, Padding: opts.RSAPadding, Digest: digest, Message: message}
	request, err := crypto.MarshalTenantSignRequest(approverTestTenant, intent)
	if err != nil {
		return nil, err
	}
	var answer bytes.Buffer
	if err := runSignApprover(c.policyPath, c.keyPath, c.logPath, bytes.NewReader(request), &answer, time.Now()); err != nil {
		return nil, fmt.Errorf("tenant approver: %w", err)
	}
	approval, err := base64.StdEncoding.DecodeString(strings.TrimSpace(answer.String()))
	if err != nil {
		return nil, err
	}
	intent.Message = nil // the signer sees the tuple, not the content
	if _, _, err := crypto.VerifyTenantSignApproval(c.pinned, approverTestTenant, intent, approval, time.Now()); err != nil {
		return nil, err
	}
	return c.SignDigest(digest, opts)
}

// A tenant creates its approver key, writes its policy, and from then on its
// CA issues the names the policy allows and nothing else, whoever asks. Each
// decision lands in the tenant's own log.
func TestSignApproverLetsTheTenantDecideWhatItsCASigns(t *testing.T) {
	dir := t.TempDir()
	keyPath, policyPath, logPath := filepath.Join(dir, "approver.key"), filepath.Join(dir, "policy.json"), filepath.Join(dir, "decisions.log")

	var publicPEM bytes.Buffer
	if err := runSignApproverKeygen(keyPath, &publicPEM); err != nil {
		t.Fatal(err)
	}
	if err := runSignApproverKeygen(keyPath, &bytes.Buffer{}); err == nil {
		t.Fatal("keygen overwrote an existing approver key")
	}
	pinned, err := crypto.ParseTenantSignApprovers(publicPEM.Bytes())
	if err != nil {
		t.Fatalf("the printed public key is not what a signer pins: %v", err)
	}
	policy := `{"tenant_id":"` + approverTestTenant + `","allowed_dns_names":["*.corp.example.test"],"max_validity":"48h"}`
	if err := os.WriteFile(policyPath, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	caDER, err := crypto.SelfSignedCACert(caKey, "tenant root", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca := tenantGatedCA{DigestSigner: caKey, policyPath: policyPath, keyPath: keyPath, logPath: logPath, pinned: pinned}

	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer leafKey.Destroy()
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "db.corp.example.test"}, leafKey)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := crypto.SignServerCertFromCSR(caDER, ca, csr, []string{"db.corp.example.test"}, time.Hour); err != nil {
		t.Fatalf("certificate inside the tenant's policy: %v", err)
	}
	_, err = crypto.SignServerCertFromCSR(caDER, ca, csr, []string{"login.bank.example.test"}, time.Hour)
	if err == nil || !strings.Contains(err.Error(), "does not allow") {
		t.Fatalf("certificate outside the tenant's policy: err = %v, want the approver's refusal", err)
	}
	if _, err := crypto.SignServerCertFromCSR(caDER, ca, csr, []string{"db.corp.example.test"}, 30*24*time.Hour); err == nil {
		t.Fatal("certificate valid for longer than the tenant's policy was signed")
	}

	raw, err := os.ReadFile(logPath) // #nosec G304 -- a path under this test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	var approved, refused int
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var decision signApproverDecision
		if err := json.Unmarshal([]byte(line), &decision); err != nil {
			t.Fatalf("decision log line %q: %v", line, err)
		}
		if decision.Approved {
			approved++
		} else if decision.Reason == "" {
			t.Fatalf("refusal with no reason: %q", line)
		} else {
			refused++
		}
	}
	if approved != 1 || refused != 2 {
		t.Fatalf("decision log holds %d approvals and %d refusals, want 1 and 2", approved, refused)
	}

	// A key file others can read is refused: whoever reads it approves.
	if err := os.Chmod(keyPath, 0o644); err != nil { // #nosec G302 -- the test needs a readable key file to prove it is refused
		t.Fatal(err)
	}
	if _, err := crypto.SignServerCertFromCSR(caDER, ca, csr, []string{"db.corp.example.test"}, time.Hour); err == nil {
		t.Fatal("approver used a key file readable by others")
	}
}

func TestSignApproverPolicyRefusesWhatItCannotEnforce(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"no tenant":     `{"allowed_dns_names":["a.example.test"],"max_validity":"1h"}`,
		"no validity":   `{"tenant_id":"` + approverTestTenant + `","allowed_dns_names":["a.example.test"]}`,
		"unknown field": `{"tenant_id":"` + approverTestTenant + `","max_validity":"1h","allow_everything":true}`,
		"long approval": `{"tenant_id":"` + approverTestTenant + `","max_validity":"1h","approval_lifetime":"24h"}`,
		"bad pattern":   `{"tenant_id":"` + approverTestTenant + `","max_validity":"1h","allowed_dns_names":["*"]}`,
	} {
		path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".json")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadSignApproverPolicy(path); err == nil {
			t.Errorf("%s: policy was accepted", name)
		}
	}
}
