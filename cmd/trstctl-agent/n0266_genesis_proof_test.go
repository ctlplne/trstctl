// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/succession"
)

// TestN0266GenesisProofBindsTenantIdentityAndKey: the one-shot prints a body
// whose proof verifies only for the named tenant, identity and scope.
func TestN0266GenesisProofBindsTenantIdentityAndKey(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	pkcs8, err := key.PKCS8()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "workload.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := printWorkloadGenesisProof(&out, path, "tenant-a", "spiffe://qa.local/w", "spiffe://qa.local"); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Algorithm         string `json:"algorithm"`
		PublicKeyPEM      string `json:"public_key_pem"`
		ProofOfPossession []byte `json:"proof_of_possession"`
	}
	if err := json.Unmarshal(out.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.ParsePublicKeyPEM([]byte(body.PublicKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	message := func(tenant, identity string) []byte {
		return succession.GenesisPossessionMessage(tenant, identity, "spiffe://qa.local", pub.Algorithm, pub.DER)
	}
	if err := crypto.VerifyMessage(pub.DER, message("tenant-a", "spiffe://qa.local/w"), body.ProofOfPossession); err != nil {
		t.Fatalf("proof does not verify for its own binding: %v", err)
	}
	if crypto.VerifyMessage(pub.DER, message("tenant-b", "spiffe://qa.local/w"), body.ProofOfPossession) == nil ||
		crypto.VerifyMessage(pub.DER, message("tenant-a", "spiffe://qa.local/other"), body.ProofOfPossession) == nil {
		t.Fatal("proof verifies for another tenant or identity")
	}
	if err := printWorkloadGenesisProof(&out, path, "", "spiffe://qa.local/w", "spiffe://qa.local"); err == nil {
		t.Fatal("a proof without a tenant was printed")
	}
}
