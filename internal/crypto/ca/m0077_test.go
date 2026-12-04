// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"testing"
	"time"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
)

// M0077: the reference CA fails closed on policy inputs.
func TestM0077UnknownEKURefused(t *testing.T) {
	if _, err := NewRoot(CASpec{CommonName: "m0077 root", EKUs: []string{"timeStamping"}, TTL: time.Hour}); err == nil {
		t.Fatal("NewRoot accepted an unknown EKU name")
	}
	root, err := NewRoot(CASpec{CommonName: "m0077 root", EKUs: []string{"serverAuth"}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	if _, err := root.CreateIntermediate(CASpec{CommonName: "m0077 int", EKUs: []string{"OCSPSigning"}}); err == nil {
		t.Fatal("CreateIntermediate accepted an unknown EKU name")
	}
}

func TestM0077IntermediateCannotWidenParent(t *testing.T) {
	root, err := NewRoot(CASpec{CommonName: "m0077 root", PermittedDNSDomains: []string{"corp.test"}, EKUs: []string{"serverAuth"}, MaxPathLen: 1, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	if _, err := root.CreateIntermediate(CASpec{CommonName: "wide", PermittedDNSDomains: []string{"other.test"}}); err == nil {
		t.Fatal("intermediate with disjoint name constraints was accepted")
	}
	if _, err := root.CreateIntermediate(CASpec{CommonName: "wide eku", EKUs: []string{"codeSigning"}}); err == nil {
		t.Fatal("intermediate widening the parent's EKUs was accepted")
	}
	child, err := root.CreateIntermediate(CASpec{CommonName: "ok", PermittedDNSDomains: []string{"a.corp.test"}, TTL: 100 * time.Hour})
	if err != nil {
		t.Fatalf("narrowing intermediate refused: %v", err)
	}
	t.Cleanup(child.Destroy)
	if child.cert.NotAfter.After(root.cert.NotAfter) {
		t.Fatal("intermediate outlives its parent")
	}
}

func TestM0077DisjointProfileDoesNotClearClamp(t *testing.T) {
	root, err := NewRoot(CASpec{CommonName: "m0077 root", PermittedDNSDomains: []string{"corp.test"}, TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(root.Destroy)
	prof := boundarycrypto.LeafProfile{PermittedDNSSuffixes: []string{"other.test"}}
	if _, err := root.IssueLeafWithProfile(leafCSR(t, "x.other.test", []string{"x.other.test"}), time.Minute, prof); err == nil {
		t.Fatal("disjoint profile issued a leaf outside the CA's lane")
	}
}
