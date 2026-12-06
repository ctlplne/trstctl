// SPDX-License-Identifier: BUSL-1.1

package pqc

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// While the FIPS module is active, no post-quantum operation that runs outside
// the module is served. ML-KEM-768 and ML-KEM-1024 run inside it and stay
// available; ML-KEM-512, a key held in the earlier expanded form, and every
// post-quantum signature are refused.
func TestEveryOperationIsRefusedWhileTheFIPSModuleIsActive(t *testing.T) {
	signer, err := GenerateKey(MLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	signature, err := signer.Sign([]byte("message"), crypto.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	signerBytes, err := signer.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	hashBased, err := GenerateSLHDSAKey(SLHDSA128f)
	if err != nil {
		t.Fatal(err)
	}
	defer hashBased.Destroy()
	hashSignature, err := hashBased.Sign([]byte("message"), crypto.SignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	hashBytes, err := hashBased.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	kemKey, err := GenerateKEMKey(MLKEM512)
	if err != nil {
		t.Fatal(err)
	}
	defer kemKey.Destroy()
	ciphertext, _, err := Encapsulate(kemKey.Public())
	if err != nil {
		t.Fatal(err)
	}
	kemBytes, err := kemKey.PrivateKeyBytes()
	if err != nil {
		t.Fatal(err)
	}
	// An ML-KEM-768 key in the expanded form an earlier build sealed.
	scheme, _ := kemSchemeFor(MLKEM768)
	_, expanded := scheme.DeriveKeyPair(make([]byte, scheme.SeedSize()))
	expandedBytes, err := expanded.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	legacyKey, err := NewKEMPrivateKey(MLKEM768, expandedBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer legacyKey.Destroy()
	if legacyKey.InModule() {
		t.Fatal("an expanded-form key reports that it runs in the module")
	}
	legacyCiphertext, _, err := Encapsulate(legacyKey.Public())
	if err != nil {
		t.Fatal(err)
	}

	fipsActive = func() bool { return true }
	t.Cleanup(func() { fipsActive = crypto.FIPSEnabled })
	operations := map[string]func() error{
		"generate ML-DSA":        func() error { _, err := GenerateKey(MLDSA44); return err },
		"generate hybrid":        func() error { _, err := GenerateKey(HybridEd25519Dilithium3); return err },
		"load ML-DSA":            func() error { _, err := NewSignerFromPrivateKey(MLDSA65, signerBytes); return err },
		"sign ML-DSA":            func() error { _, err := signer.Sign([]byte("message"), crypto.SignOptions{}); return err },
		"verify ML-DSA":          func() error { return Verify(signer.Public(), []byte("message"), signature) },
		"generate SLH-DSA":       func() error { _, err := GenerateSLHDSAKey(SLHDSA128f); return err },
		"load SLH-DSA":           func() error { _, err := NewSLHDSAKeyFromPrivateKey(SLHDSA128f, hashBytes); return err },
		"sign SLH-DSA":           func() error { _, err := hashBased.Sign([]byte("message"), crypto.SignOptions{}); return err },
		"verify SLH-DSA":         func() error { return VerifySLHDSA(hashBased.Public(), []byte("message"), hashSignature) },
		"generate ML-KEM-512":    func() error { _, err := GenerateKEMKey(MLKEM512); return err },
		"derive ML-KEM-512":      func() error { _, err := DeriveKEMKey(MLKEM512, make([]byte, 64)); return err },
		"load ML-KEM-512":        func() error { _, err := NewKEMPrivateKey(MLKEM512, kemBytes); return err },
		"encapsulate ML-KEM-512": func() error { _, _, err := Encapsulate(kemKey.Public()); return err },
		"decapsulate ML-KEM-512": func() error { _, err := kemKey.Decapsulate(ciphertext); return err },
		"load expanded ML-KEM":   func() error { _, err := NewKEMPrivateKey(MLKEM768, expandedBytes); return err },
		"decapsulate expanded ML-KEM": func() error {
			_, err := legacyKey.Decapsulate(legacyCiphertext)
			return err
		},
		"deterministic encapsulation": func() error {
			_, _, err := EncapsulateDeterministically(legacyKey.Public(), make([]byte, 32))
			return err
		},
		"interoperable ML-DSA": func() error { _, _, err := GenerateInteroperableMLDSAKey(MLDSA65); return err },
	}
	for name, operation := range operations {
		if err := operation(); !errors.Is(err, crypto.ErrPQCNotFIPSValidated) {
			t.Errorf("%s: error = %v, want the FIPS refusal", name, err)
		}
	}
}

// The two ML-KEM parameter sets in the Go Cryptographic Module keep working
// while the module is active: generate, reload from the sealed seed,
// encapsulate and decapsulate.
func TestModuleMLKEMStaysAvailableWhileTheFIPSModuleIsActive(t *testing.T) {
	fipsActive = func() bool { return true }
	t.Cleanup(func() { fipsActive = crypto.FIPSEnabled })
	for _, algorithm := range []crypto.Algorithm{MLKEM768, MLKEM1024} {
		key, err := GenerateKEMKey(algorithm)
		if err != nil {
			t.Fatalf("%s generate: %v", algorithm, err)
		}
		if !key.InModule() {
			t.Fatalf("%s: a fresh key does not run in the module", algorithm)
		}
		seed, err := key.PrivateKeyBytes()
		if err != nil {
			t.Fatal(err)
		}
		if len(seed) != crypto.MLKEMSeedSize {
			t.Fatalf("%s: private form is %d bytes, want the %d-byte seed", algorithm, len(seed), crypto.MLKEMSeedSize)
		}
		reloaded, err := NewKEMPrivateKey(algorithm, seed)
		if err != nil {
			t.Fatalf("%s reload: %v", algorithm, err)
		}
		ciphertext, shared, err := Encapsulate(key.Public())
		if err != nil {
			t.Fatalf("%s encapsulate: %v", algorithm, err)
		}
		opened, err := reloaded.Decapsulate(ciphertext)
		if err != nil || string(opened) != string(shared) {
			t.Fatalf("%s decapsulate: %v, secrets equal = %v", algorithm, err, string(opened) == string(shared))
		}
		key.Destroy()
		reloaded.Destroy()
	}
}

// Run with GODEBUG=fips140=on, or in a FIPS build, this proves the refusal
// against the real module state instead of the test seam.
func TestRefusalFollowsTheRealFIPSModuleState(t *testing.T) {
	_, err := GenerateKey(MLDSA65)
	if crypto.FIPSEnabled() != errors.Is(err, crypto.ErrPQCNotFIPSValidated) {
		t.Fatalf("FIPS module active = %v, generate error = %v", crypto.FIPSEnabled(), err)
	}
}
