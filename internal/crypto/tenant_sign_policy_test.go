// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

const policyTenant = "7c1f0a52-3b1e-4f0e-9a51-3f6d2c8e4b10"

// toBeSigned returns the body a CA would be asked to sign for a leaf.
func toBeSignedLeaf(ca *deliveredLeafCA, mutate func(*x509.Certificate)) ([]byte, error) {
	leafPEM, err := ca.buildLeaf(mutate)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(leafPEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return cert.RawTBSCertificate, nil
}

func intentOver(message []byte) SignIntent {
	digest, _ := Digest(SHA256, message)
	return SignIntent{KeyHandle: "tenant-ca", Purpose: 1, Hash: SHA256, Digest: digest, Message: message}
}

// The tenant's approver reads the certificate it is asked to approve and
// holds it to the tenant's own policy. A control plane that asks for a name,
// a lifetime or a kind of certificate outside that policy gets no approval.
func TestTenantSignPolicyJudgesTheContentToBeSigned(t *testing.T) {
	ca := newDeliveredLeafCA(t, "tenant root", nil)
	policy := TenantSignPolicy{
		TenantID: policyTenant, AllowedDNSNames: []string{"*.corp.example.test"}, AllowedIPRanges: []string{"10.20.0.0/16"},
		MaxValidity: 48 * time.Hour, AllowCRLs: true, AllowOCSPResponders: true,
	}
	now := time.Now()
	cases := []struct {
		name    string
		mutate  func(*x509.Certificate)
		policy  func(*TenantSignPolicy)
		wantErr string
	}{
		{name: "allowed name", mutate: func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} }},
		{name: "allowed address", mutate: func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("10.20.3.4")} }},
		{name: "name outside the list", mutate: func(c *x509.Certificate) { c.DNSNames = []string{"login.bank.example.test"} }, wantErr: "does not allow"},
		{name: "one bad name among good", mutate: func(c *x509.Certificate) {
			c.DNSNames = []string{"db.corp.example.test", "evil.example.test"}
		}, wantErr: "does not allow"},
		{name: "mail address", mutate: func(c *x509.Certificate) {
			c.DNSNames = []string{"db.corp.example.test"}
			c.EmailAddresses = []string{"root@corp.example.test"}
		}, wantErr: "mail address"},
		{name: "too long", mutate: func(c *x509.Certificate) {
			c.DNSNames = []string{"db.corp.example.test"}
			c.NotAfter = time.Now().Add(72 * time.Hour)
		}, wantErr: "longer than"},
		{name: "backdated", mutate: func(c *x509.Certificate) {
			c.DNSNames = []string{"db.corp.example.test"}
			c.NotBefore = time.Now().Add(-40 * time.Hour)
			c.NotAfter = time.Now().Add(-30 * time.Hour)
		}, wantErr: "does not start now"},
		{name: "a new CA", mutate: func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		}, wantErr: "CA certificate"},
		{name: "a new CA when allowed", mutate: func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
		}, policy: func(p *TenantSignPolicy) { p.AllowCACertificates = true }},
		{name: "OCSP responder", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		}},
		{name: "OCSP responder when not allowed", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
		}, policy: func(p *TenantSignPolicy) { p.AllowOCSPResponders = false }, wantErr: "OCSP responder"},
		{name: "OCSP usage with a host name is a leaf", mutate: func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
			c.DNSNames = []string{"login.bank.example.test"}
		}, wantErr: "does not allow"},
		{name: "other key handle", mutate: func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} },
			policy: func(p *TenantSignPolicy) { p.KeyHandles = []string{"another-ca"} }, wantErr: "key handle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tbs, err := toBeSignedLeaf(ca, tc.mutate)
			if err != nil {
				t.Fatal(err)
			}
			p := policy
			if tc.policy != nil {
				tc.policy(&p)
			}
			err = CheckTenantSignRequest(policyTenant, intentOver(tbs), p, now)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
		})
	}

	tbs, err := toBeSignedLeaf(ca, func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} })
	if err != nil {
		t.Fatal(err)
	}
	// The digest alone, or a digest of something else, earns no approval.
	blind := intentOver(tbs)
	blind.Message = nil
	if err := CheckTenantSignRequest(policyTenant, blind, policy, now); err == nil {
		t.Fatal("approved a digest with no content shown")
	}
	swapped := intentOver(tbs)
	swapped.Digest, _ = Digest(SHA256, []byte("something else"))
	if err := CheckTenantSignRequest(policyTenant, swapped, policy, now); err == nil {
		t.Fatal("approved content that the digest does not cover")
	}
	if err := CheckTenantSignRequest("0d9b6c1e-58a4-4a6d-b0a7-91b1f0e7c2aa", intentOver(tbs), policy, now); err == nil {
		t.Fatal("approved a request for another tenant")
	}
	if err := CheckTenantSignRequest(policyTenant, intentOver([]byte("not ASN.1 at all")), policy, now); err == nil {
		t.Fatal("approved content that is neither a certificate nor a revocation list")
	}

	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, func() *x509.Certificate { c := *ca.cert; c.KeyUsage |= x509.KeyUsageCRLSign; return &c }(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckTenantSignRequest(policyTenant, intentOver(crl.RawTBSRevocationList), policy, now); err != nil {
		t.Fatalf("revocation list refused: %v", err)
	}
	noCRL := policy
	noCRL.AllowCRLs = false
	if err := CheckTenantSignRequest(policyTenant, intentOver(crl.RawTBSRevocationList), noCRL, now); err == nil {
		t.Fatal("approved a revocation list the policy does not allow")
	}
}

// The request crosses from the control plane to the tenant's side as JSON.
// What comes out the far end must be the same signing tuple, or the approval
// would not match what the signer is asked to sign.
func TestTenantSignRequestRoundTripsToAnApprovalTheSignerAccepts(t *testing.T) {
	ca := newDeliveredLeafCA(t, "tenant root", nil)
	approver, pinned := tenantApproverKey(t)
	tbs, err := toBeSignedLeaf(ca, func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} })
	if err != nil {
		t.Fatal(err)
	}
	intent := intentOver(tbs)
	intent.Padding = RSAPadding("pkcs1v15")
	request, err := MarshalTenantSignRequest(policyTenant, intent)
	if err != nil {
		t.Fatal(err)
	}
	policy := TenantSignPolicy{TenantID: policyTenant, AllowedDNSNames: []string{"*.corp.example.test"}, MaxValidity: 2 * time.Hour}
	now := time.Now()
	approval, _, err := ApproveTenantSignRequest(request, policy, approver, time.Minute, now)
	if err != nil {
		t.Fatal(err)
	}
	// The signer sees the tuple without the content.
	wire := intent
	wire.Message = nil
	if _, _, err := VerifyTenantSignApproval([]PublicKey{pinned}, policyTenant, wire, approval, now); err != nil {
		t.Fatalf("signer-side check of the approval: %v", err)
	}
	if _, _, err := ApproveTenantSignRequest([]byte(`{"tenant_id":"x","surprise":1}`), policy, approver, time.Minute, now); err == nil {
		t.Fatal("approved a request with an unknown field")
	}
	policy.AllowedDNSNames = []string{"*.other.example.test"}
	if _, _, err := ApproveTenantSignRequest(request, policy, approver, time.Minute, now); err == nil {
		t.Fatal("approved a request the policy does not allow")
	}
}

func FuzzParseTenantSignRequest(f *testing.F) {
	f.Add([]byte(`{"tenant_id":"t","key_handle":"h","purpose":1,"hash":"SHA256","padding":"","digest_b64":"AAAA"}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, request []byte) {
		_, _, _ = ParseTenantSignRequest(request)
	})
}

func FuzzCheckTenantSignRequest(f *testing.F) {
	ca, err := buildDeliveredLeafCA("root", nil)
	if err != nil {
		f.Fatal(err)
		return
	}
	seed, err := toBeSignedLeaf(ca, func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} })
	if err != nil {
		f.Fatal(err)
		return
	}
	policy := TenantSignPolicy{TenantID: policyTenant, AllowedDNSNames: []string{"*.corp.example.test"}, MaxValidity: time.Hour, AllowCRLs: true}
	f.Add(seed)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, message []byte) {
		_ = CheckTenantSignRequest(policyTenant, intentOver(message), policy, time.Now())
	})
}
