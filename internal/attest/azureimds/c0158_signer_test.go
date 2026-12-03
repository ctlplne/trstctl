// SPDX-License-Identifier: BUSL-1.1

package azureimds

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// C0158: the CA above Azure's metadata certificate issues to other parties
// too. A document signed by some other certificate under that CA is refused;
// one signed by a certificate carrying the metadata service's name is
// accepted, and an expired document is refused.
func TestAzureDocumentSignerMustBeTheMetadataServiceC0158(t *testing.T) {
	doc := []byte(`{"vmId":"vm-1","subscriptionId":"sub-1","resourceGroupName":"rg","location":"eastus"}`)
	forged, ca, err := crypto.SignCMSUnderCA(doc, "attacker.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Attestor{Roots: [][]byte{ca}}).Attest(context.Background(), forged); err == nil || !strings.Contains(err.Error(), "metadata service") {
		t.Fatalf("a document signed by another certificate under the trusted CA: err=%v", err)
	}
	for _, name := range []string{"metadata.azure.com", "eastus.metadata.azure.com", "metadata.azure.us"} {
		genuine, ca, err := crypto.SignCMSUnderCA(doc, name)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := (&Attestor{Roots: [][]byte{ca}}).Attest(context.Background(), genuine); err != nil || got.Subject != "vm-1" {
			t.Fatalf("%s: %v %+v", name, err, got)
		}
	}
	lookalike, ca, err := crypto.SignCMSUnderCA(doc, "metadata.azure.com.attacker.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Attestor{Roots: [][]byte{ca}}).Attest(context.Background(), lookalike); err == nil {
		t.Fatal("a lookalike signer name was accepted")
	}
	custom, ca, err := crypto.SignCMSUnderCA(doc, "imds.private.example")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Attestor{Roots: [][]byte{ca}, SignerNames: []string{"imds.private.example"}}).Attest(context.Background(), custom); err != nil {
		t.Fatalf("a configured signer name was refused: %v", err)
	}

	expired := []byte(`{"vmId":"vm-1","subscriptionId":"sub-1","timeStamp":{"createdOn":"11/28/26 00:00:00 -0000","expiresOn":"11/28/26 06:00:00 -0000"}}`)
	signed, root, err := crypto.SignCMS(expired)
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) func() time.Time {
		return func() time.Time { v, _ := time.Parse(time.RFC3339, s); return v }
	}
	if _, err := (&Attestor{Roots: [][]byte{root}, Now: at("2026-11-28T07:00:00Z")}).Attest(context.Background(), signed); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("an expired document: err=%v", err)
	}
	if _, err := (&Attestor{Roots: [][]byte{root}, Now: at("2026-11-28T05:00:00Z")}).Attest(context.Background(), signed); err != nil {
		t.Fatalf("a current document was refused: %v", err)
	}
}
