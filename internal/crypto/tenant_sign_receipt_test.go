// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

// receiptFor plays the issuance path for one leaf: the tenant's approver
// approves the body the CA signs, and the signer keeps the receipt.
func receiptFor(ca *deliveredLeafCA, approver DigestSigner, tenantID string, mutate func(*x509.Certificate)) (leafPEM, receipt []byte, err error) {
	leafPEM, err = ca.buildLeaf(mutate)
	if err != nil {
		return nil, nil, err
	}
	digest, err := CertificateSignedDigest(leafPEM)
	if err != nil {
		return nil, nil, err
	}
	intent := SignIntent{KeyHandle: "tenant-ca", Purpose: 1, Hash: SHA256, Digest: digest}
	approval, err := SignTenantSignApproval(approver, tenantID, intent, time.Now().Add(time.Minute))
	if err != nil {
		return nil, nil, err
	}
	receipt, err = NewTenantSignReceipt(intent, approval).Marshal()
	return leafPEM, receipt, err
}

// A receipt proves the tenant approved one exact certificate. It stays good
// after the approval's short life has passed, and it proves nothing about
// any other certificate, tenant or approver.
func TestTenantSignReceiptProvesTheTenantApprovedThisCertificate(t *testing.T) {
	ca := newDeliveredLeafCA(t, "tenant root", nil)
	approver, pinned := tenantApproverKey(t)
	stranger, _ := tenantApproverKey(t)
	names := func(c *x509.Certificate) { c.DNSNames = []string{"db.corp.example.test"} }

	leaf, receipt, err := receiptFor(ca, approver, policyTenant, names)
	if err != nil {
		t.Fatal(err)
	}
	approvers := []PublicKey{pinned}
	if err := VerifyTenantSignReceipt(approvers, policyTenant, leaf, receipt); err != nil {
		t.Fatalf("receipt for the approved certificate: %v", err)
	}

	// The same CA key signs a second certificate for the same name with no
	// approval. The first certificate's receipt does not cover it.
	unapproved, err := ca.buildLeaf(names)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTenantSignReceipt(approvers, policyTenant, unapproved, receipt); err == nil {
		t.Fatal("a receipt covered a certificate the tenant never approved")
	}
	if err := VerifyTenantSignReceipt(approvers, "0d9b6c1e-58a4-4a6d-b0a7-91b1f0e7c2aa", leaf, receipt); err == nil {
		t.Fatal("a receipt verified for another tenant")
	}
	_, forged, err := receiptFor(ca, stranger, policyTenant, names)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyTenantSignReceipt(approvers, policyTenant, leaf, forged); err == nil {
		t.Fatal("a receipt signed by an unpinned key verified")
	}
	if err := VerifyTenantSignReceipt(approvers, policyTenant, leaf, []byte(`{"key_handle":"tenant-ca"}`)); err == nil {
		t.Fatal("a receipt with no approval verified")
	}

	policy := DeliveredLeafPolicy{PinnedRootsPEM: ca.pem, AllowedDNSNames: []string{"*.corp.example.test"},
		ApprovalTenantID: policyTenant, ApproverKeysPEM: MarshalPublicKeyPEM(pinned.DER)}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := CheckDeliveredLeafReceipt(leaf, policy, receipt); err != nil {
		t.Fatalf("host rule with the receipt: %v", err)
	}
	if err := CheckDeliveredLeafReceipt(leaf, policy, nil); err == nil {
		t.Fatal("host rule accepted a certificate with no receipt")
	}
	policy.ApprovalTenantID = ""
	if err := policy.Validate(); err == nil {
		t.Fatal("approver keys with no tenant were accepted as a policy")
	}
}

func FuzzVerifyTenantSignReceipt(f *testing.F) {
	ca, err := buildDeliveredLeafCA("root", nil)
	if err != nil {
		f.Fatal(err)
		return
	}
	approver, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		f.Fatal(err)
		return
	}
	leaf, receipt, err := receiptFor(ca, approver, policyTenant, func(c *x509.Certificate) { c.DNSNames = []string{"a.example.test"} })
	if err != nil {
		f.Fatal(err)
		return
	}
	approvers := []PublicKey{approver.Public()}
	f.Add(leaf, receipt)
	f.Add([]byte(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x00}})), []byte(`{}`))
	f.Fuzz(func(t *testing.T, certPEM, encoded []byte) {
		_ = VerifyTenantSignReceipt(approvers, policyTenant, certPEM, encoded)
		_, _ = CertificateSignedDigest(certPEM)
	})
}
