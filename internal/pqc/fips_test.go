// SPDX-License-Identifier: BUSL-1.1

package pqc

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// While the FIPS module is active no post-quantum operation runs: the
// implementations are outside the validated module.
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
	kemKey, err := GenerateKEMKey(MLKEM768)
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

	fipsActive = func() bool { return true }
	t.Cleanup(func() { fipsActive = crypto.FIPSEnabled })
	operations := map[string]func() error{
		"generate ML-DSA":      func() error { _, err := GenerateKey(MLDSA44); return err },
		"generate hybrid":      func() error { _, err := GenerateKey(HybridEd25519Dilithium3); return err },
		"load ML-DSA":          func() error { _, err := NewSignerFromPrivateKey(MLDSA65, signerBytes); return err },
		"sign ML-DSA":          func() error { _, err := signer.Sign([]byte("message"), crypto.SignOptions{}); return err },
		"verify ML-DSA":        func() error { return Verify(signer.Public(), []byte("message"), signature) },
		"generate SLH-DSA":     func() error { _, err := GenerateSLHDSAKey(SLHDSA128f); return err },
		"load SLH-DSA":         func() error { _, err := NewSLHDSAKeyFromPrivateKey(SLHDSA128f, hashBytes); return err },
		"sign SLH-DSA":         func() error { _, err := hashBased.Sign([]byte("message"), crypto.SignOptions{}); return err },
		"verify SLH-DSA":       func() error { return VerifySLHDSA(hashBased.Public(), []byte("message"), hashSignature) },
		"generate ML-KEM":      func() error { _, err := GenerateKEMKey(MLKEM768); return err },
		"derive ML-KEM":        func() error { _, err := DeriveKEMKey(MLKEM768, make([]byte, 64)); return err },
		"load ML-KEM":          func() error { _, err := NewKEMPrivateKey(MLKEM768, kemBytes); return err },
		"encapsulate ML-KEM":   func() error { _, _, err := Encapsulate(kemKey.Public()); return err },
		"decapsulate ML-KEM":   func() error { _, err := kemKey.Decapsulate(ciphertext); return err },
		"interoperable ML-DSA": func() error { _, _, err := GenerateInteroperableMLDSAKey(MLDSA65); return err },
	}
	for name, operation := range operations {
		if err := operation(); !errors.Is(err, crypto.ErrPQCNotFIPSValidated) {
			t.Errorf("%s: error = %v, want the FIPS refusal", name, err)
		}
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
