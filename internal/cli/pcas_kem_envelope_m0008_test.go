// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pqc"
	"trstctl.com/trstctl/internal/succession"
	pcaskem "trstctl.com/trstctl/internal/succession/kem"
)

type m0008Custody struct {
	be  crypto.Backend
	pub []byte
}

func (c *m0008Custody) GeneratePairedSigningKey(string) (crypto.Signer, error) {
	return c.be.GenerateKey(crypto.ECDSAP384)
}

func (c *m0008Custody) GenerateKEMSuccessor(_, alg string) ([]byte, error) {
	k, err := pqc.GenerateKEMKey(crypto.Algorithm(alg))
	if err != nil {
		return nil, err
	}
	c.pub = k.Public().DER
	return c.pub, nil
}

// TestPCASKEMEnvelopeUsesOnlyAKeyTheVerifiedChainNames is M0008: the control
// plane that serves a KEM public key is not trusted to name it. A data key is
// wrapped only to the key that a chain verified from the pinned trust root
// names for that epoch.
func TestPCASKEMEnvelopeUsesOnlyAKeyTheVerifiedChainNames(t *testing.T) {
	be := crypto.NewSoftwareBackend()
	root, err := be.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	pred, err := be.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	const identity, tenant = "spiffe://d/kem", "11111111-1111-4111-8111-111111111111"
	genesis := succession.GenesisRecord{DeploymentScope: "spiffe://d", IdentityID: identity, TenantID: tenant,
		Algorithm: pred.Algorithm(), PublicKey: pred.Public().DER}
	digest, err := succession.GenesisDigest(genesis)
	if err != nil {
		t.Fatal(err)
	}
	if genesis.TrustRootAtt, err = root.Sign(digest, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	custody := &m0008Custody{be: be}
	rec, err := pcaskem.MintPairedThroughSigner(succession.CommitmentFields{
		DeploymentScope: "spiffe://d", IdentityID: identity, TenantID: tenant, PredecessorEpoch: 0, Epoch: 1,
		PredecessorAlg: pred.Algorithm(), PredecessorPub: pred.Public().DER,
		PolicyRef: "p", HashAlg: succession.HashAlgSHA256, NotBefore: 1, NotAfter: 1000,
	}, pred, custody, "paired-1", "kem-1", string(pqc.MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	write := func(name string, v any) string {
		t.Helper()
		raw, ok := v.([]byte)
		if !ok {
			if raw, err = json.Marshal(v); err != nil {
				t.Fatal(err)
			}
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	chain := write("chain.json", map[string]any{"identity_id": identity, "genesis": genesis,
		"trust_root_public_der": root.Public().DER, "records": [][]byte{encoded}})
	publicKey := func(der []byte) string {
		return write("pub.json", map[string]any{"identity_id": identity, "epoch": 1, "kem_algorithm": string(pqc.MLKEM768), "public_key_der": der})
	}
	dek := write("dek", []byte("0123456789abcdef0123456789abcdef"))
	pin := hex.EncodeToString(crypto.SHA256Sum(root.Public().DER))

	if _, err := buildPCASKEMEnvelope(publicKey(custody.pub), chain, pin, dek, "backup:1", "default"); err != nil {
		t.Fatalf("a key the pinned chain names was refused: %v", err)
	}

	// A control plane that swaps in its own key.
	attacker, err := pqc.GenerateKEMKey(pqc.MLKEM768)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := buildPCASKEMEnvelope(publicKey(attacker.Public().DER), chain, pin, dek, "backup:1", "default"); err == nil ||
		!strings.Contains(err.Error(), "does not hold the key the verified chain names") {
		t.Fatalf("a substituted KEM key was used: %v", err)
	}
	// A substituted key with a record rewritten to name it has no valid binding.
	forged := rec
	forged.KEMPub = attacker.Public().DER
	forgedJSON, _ := json.Marshal(forged)
	forgedChain := write("forged.json", map[string]any{"identity_id": identity, "genesis": genesis,
		"trust_root_public_der": root.Public().DER, "records": [][]byte{forgedJSON}})
	if _, err := buildPCASKEMEnvelope(publicKey(attacker.Public().DER), forgedChain, pin, dek, "backup:1", "default"); err == nil {
		t.Fatal("a record rewritten to name a substituted key was accepted")
	}
	// A whole chain re-rooted at the attacker's own trust root fails the pin.
	other, err := be.GenerateKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	rerooted := genesis
	if rerooted.TrustRootAtt, err = other.Sign(digest, crypto.SignOptions{Hash: crypto.SHA256}); err != nil {
		t.Fatal(err)
	}
	rerootedChain := write("rerooted.json", map[string]any{"identity_id": identity, "genesis": rerooted,
		"trust_root_public_der": other.Public().DER, "records": [][]byte{encoded}})
	if _, err := buildPCASKEMEnvelope(publicKey(custody.pub), rerootedChain, pin, dek, "backup:1", "default"); err == nil ||
		!strings.Contains(err.Error(), "not the one pinned") {
		t.Fatalf("a chain under an unpinned trust root was accepted: %v", err)
	}

	// Without a chain and a pin the command does not run.
	var out, errOut strings.Builder
	if code := runPCASKEMEnvelope([]string{"--public-key", publicKey(custody.pub), "--dek-file", dek, "--target-ref", "backup:1"}, &out, &errOut); code != 2 ||
		!strings.Contains(errOut.String(), "--trust-root-sha256") {
		t.Fatalf("envelope without a pin: exit=%d stderr=%q", code, errOut.String())
	}
}
