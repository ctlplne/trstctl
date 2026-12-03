// SPDX-License-Identifier: BUSL-1.1

package jose

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func jwkOf(t *testing.T, m map[string]string) *ACMEKey {
	t.Helper()
	raw, _ := json.Marshal(m)
	k, err := ACMEKeyFromJWK(raw)
	if err != nil {
		t.Fatalf("ACMEKeyFromJWK(%s): %v", raw, err)
	}
	return k
}

func jwkErr(t *testing.T, m map[string]string) error {
	t.Helper()
	raw, _ := json.Marshal(m)
	_, err := ACMEKeyFromJWK(raw)
	return err
}

// C0412: one key has one thumbprint, whatever spelling the client used.
func TestC0412NonCanonicalJWKEncodingsKeepOneThumbprint(t *testing.T) {
	enc := base64.RawURLEncoding.EncodeToString

	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n, e := rk.N.Bytes(), []byte{1, 0, 1}
	base := jwkOf(t, map[string]string{"kty": "RSA", "n": enc(n), "e": enc(e)}).Thumbprint()
	padded := jwkOf(t, map[string]string{"kty": "RSA", "n": enc(append([]byte{0}, n...)), "e": enc(append([]byte{0}, e...))}).Thumbprint()
	if base != padded {
		t.Fatal("RSA key with leading zero bytes got a second thumbprint")
	}

	var ek *ecdsa.PrivateKey
	for i := 0; i < 20000; i++ {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if len(k.X.Bytes()) < 32 { // x has a leading zero byte
			ek = k
			break
		}
	}
	if ek == nil {
		t.Fatal("no P-256 key with a leading zero byte in x was generated")
	}
	full := jwkOf(t, map[string]string{"kty": "EC", "crv": "P-256", "x": enc(ek.X.FillBytes(make([]byte, 32))), "y": enc(ek.Y.FillBytes(make([]byte, 32)))}).Thumbprint()
	short := jwkOf(t, map[string]string{"kty": "EC", "crv": "P-256", "x": enc(ek.X.Bytes()), "y": enc(ek.Y.FillBytes(make([]byte, 32)))}).Thumbprint()
	if full != short {
		t.Fatal("EC key with a stripped leading zero got a second thumbprint")
	}

	x := enc(ek.X.FillBytes(make([]byte, 32)))
	y := enc(ek.Y.FillBytes(make([]byte, 32)))
	// A 32-byte value ends in a character carrying 4 unused bits; flip one.
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, x[len(x)-1])
	twin := x[:len(x)-1] + string(alphabet[last^1])
	if err := jwkErr(t, map[string]string{"kty": "EC", "crv": "P-256", "x": twin, "y": y}); err == nil {
		t.Fatal("a non-zero trailing-bit spelling of x was accepted")
	}
	if err := jwkErr(t, map[string]string{"kty": "EC", "crv": "P-256", "x": x[:10] + "\n" + x[10:], "y": y}); err == nil {
		t.Fatal("a line break inside x was accepted")
	}
}
