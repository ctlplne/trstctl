// SPDX-License-Identifier: LicenseRef-trstctl-EE

//go:build cgo

package pkcs11_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"trstctl.com/trstctl/ee/kms/pkcs11"
	"trstctl.com/trstctl/internal/crypto"
)

// A PKCS #11 3.2 token generates ML-DSA keys inside itself, sign-only and
// never extractable. Each signs whole messages with CKM_ML_DSA, a small one
// and one far past any digest size, and the signatures verify as pure ML-DSA
// under the public key the token returned. A digest is refused, an
// operation's key is reused, and it is not taken for a request of another
// type.
func TestPKCS11TokenHoldsMLDSAKeys(t *testing.T) {
	modulePath := os.Getenv("TRSTCTL_PKCS11_PQ_MODULE")
	tokenLabel := os.Getenv("TRSTCTL_PKCS11_PQ_TOKEN_LABEL")
	userPIN := os.Getenv("TRSTCTL_PKCS11_PQ_USER_PIN")
	if modulePath == "" || tokenLabel == "" || userPIN == "" {
		t.Skip("TRSTCTL_PKCS11_PQ_MODULE, TRSTCTL_PKCS11_PQ_TOKEN_LABEL, and TRSTCTL_PKCS11_PQ_USER_PIN are required")
	}
	sess, err := pkcs11.OpenModuleSession(pkcs11.ModuleConfig{
		ModulePath: modulePath, TokenLabel: tokenLabel, UserPIN: []byte(userPIN), KeyLabelPrefix: "trstctl-pq",
	})
	if err != nil {
		t.Fatalf("open the token session: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	backend := pkcs11.New(sess)
	small := []byte("a certificate signed by an ML-DSA key inside the token")
	large := bytes.Repeat([]byte("large CRL "), 20000)
	for _, alg := range []crypto.Algorithm{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		signer, err := backend.GenerateKey(alg)
		if err != nil {
			t.Fatalf("generate %s in the token: %v", alg, err)
		}
		if err := crypto.CheckMLDSAPublicKey(signer.Public()); err != nil {
			t.Fatalf("%s public key: %v", alg, err)
		}
		for _, message := range [][]byte{small, large} {
			sig, err := signer.Sign(message, crypto.SignOptions{})
			if err != nil {
				t.Fatalf("sign %d bytes with %s: %v", len(message), alg, err)
			}
			if err := crypto.VerifyPureSignature(signer.Public(), message, sig); err != nil {
				t.Fatalf("the %s signature over %d bytes does not verify: %v", alg, len(message), err)
			}
		}
		if _, err := signer.Sign(small, crypto.SignOptions{Hash: crypto.SHA256}); err == nil || !strings.Contains(err.Error(), "whole message") {
			t.Fatalf("%s took a pre-hash: %v", alg, err)
		}
	}

	ops, ok := sess.(pkcs11.OperationSession)
	if !ok {
		t.Fatal("the module session does not key objects by operation")
	}
	alg := crypto.Algorithm("ML-DSA-65")
	handle, pub, err := ops.GenerateKeyForOperation("pq-op-mldsa", alg)
	if err != nil {
		t.Fatal(err)
	}
	again, againPub, err := ops.GenerateKeyForOperation("pq-op-mldsa", alg)
	if err != nil || again != handle || !bytes.Equal(againPub, pub) {
		t.Fatalf("the operation's ML-DSA key was not reused: %v", err)
	}
	if _, _, err := ops.GenerateKeyForOperation("pq-op-mldsa", crypto.ECDSAP256); err == nil || !strings.Contains(err.Error(), "holds a ML-DSA-65 key") {
		t.Fatalf("an EC request took the operation's ML-DSA key: %v", err)
	}
	// The managed path the signer process uses: the bytes are the whole
	// message, marked crypto.HashNone; a digest is refused.
	sig, err := sess.SignDigest(handle, large, crypto.SignOptions{Hash: crypto.HashNone, RSAPadding: crypto.RSAPKCS1v15})
	if err != nil {
		t.Fatalf("managed sign: %v", err)
	}
	if err := crypto.VerifyPureSignature(crypto.PublicKey{Algorithm: alg, DER: pub}, large, sig); err != nil {
		t.Fatalf("managed signature: %v", err)
	}
	if _, err := sess.SignDigest(handle, make([]byte, 32), crypto.SignOptions{Hash: crypto.SHA256}); err == nil {
		t.Fatal("the ML-DSA key signed a digest")
	}
	// A classical key on the same token refuses a whole message.
	ecHandle, _, err := ops.GenerateKeyForOperation("pq-op-ec", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.SignDigest(ecHandle, small, crypto.SignOptions{Hash: crypto.HashNone}); err == nil {
		t.Fatal("an EC key signed a whole message")
	}
	t.Log("PKCS11_MLDSA_OK")
}
