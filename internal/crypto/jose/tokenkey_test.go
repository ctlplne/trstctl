// SPDX-License-Identifier: BUSL-1.1

package jose

import (
	"encoding/json"
	"os"
	"testing"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
)

// The fixture is the provisioner that the stock `step ca init` (step-ca 0.30.2)
// wrote: its public JWK and its encrypted private key.
func TestLoadTokenKeyOpensAStockProvisionerKey(t *testing.T) {
	raw, err := os.ReadFile("testdata/step_ca_init_provisioner.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Public       boundarycrypto.JWK `json:"public"`
		EncryptedKey string             `json:"encrypted_key"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadTokenKey([]byte(fixture.EncryptedKey), []byte("not the password")); err == nil {
		t.Fatal("a wrong password opened the key")
	}
	if _, err := LoadTokenKey([]byte(fixture.EncryptedKey), nil); err == nil {
		t.Fatal("an encrypted key loaded without a password")
	}
	key, err := LoadTokenKey([]byte(fixture.EncryptedKey), []byte("cax-lab-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if key.Algorithm() != "ES256" || key.KeyID() != fixture.Public.Kid {
		t.Fatalf("algorithm %s kid %s, want ES256 %s", key.Algorithm(), key.KeyID(), fixture.Public.Kid)
	}
	token, err := key.Sign([]byte(`{"sub":"a"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := boundarycrypto.VerifyJWTBytes(token, boundarycrypto.JWKS{Keys: []boundarycrypto.JWK{fixture.Public}}); err != nil {
		t.Fatalf("the token does not verify with the provisioner's public key: %v", err)
	}
}

func TestLoadTokenKeyFollowsTheKey(t *testing.T) {
	for _, algorithm := range []boundarycrypto.Algorithm{boundarycrypto.ECDSAP256, boundarycrypto.ECDSAP384, boundarycrypto.RSA2048} {
		signer, err := boundarycrypto.GenerateLockedKey(algorithm)
		if err != nil {
			t.Fatal(err)
		}
		pemKey, err := signer.PrivateKeyPEM()
		if err != nil {
			t.Fatal(err)
		}
		signer.Destroy()
		key, err := LoadTokenKey(pemKey, nil)
		if err != nil {
			t.Fatalf("%s: %v", algorithm, err)
		}
		token, err := key.Sign([]byte(`{}`))
		if err != nil || key.KeyID() == "" || len(token) == 0 {
			t.Fatalf("%s: token %q kid %q err %v", algorithm, token, key.KeyID(), err)
		}
		key.Destroy()
	}
	edwards := `{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDus8AXfUlU"}`
	ed, err := LoadTokenKey([]byte(edwards), nil)
	if err != nil || ed.Algorithm() != "EdDSA" || ed.KeyID() == "" {
		t.Fatalf("Ed25519 JWK: %v", err)
	}
	if _, err := ed.Sign([]byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	shared, err := LoadTokenKey([]byte("a shared secret kept in a file"), nil)
	if err != nil || shared.Algorithm() != "HS256" || shared.KeyID() != "" {
		t.Fatalf("shared secret: %v %+v", err, shared)
	}
}
