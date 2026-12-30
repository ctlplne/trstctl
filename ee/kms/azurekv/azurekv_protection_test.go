// SPDX-License-Identifier: LicenseRef-trstctl-EE

package azurekv

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// The Azure SDK 7.4 TestCRUD recordings return RSA-HSM and EC-HSM from a
// Managed HSM even when the request uses RSA or EC. Check the response
// independently of the requested type and of any private gateway.
func TestAzureSigningKeyProtection(t *testing.T) {
	const pool = "https://pool.managedhsm.azure.net"
	const vault = "https://standard.vault.azure.net"
	const version = "02d016cd07024d81a52a1684ee24a53f"
	for _, family := range []struct {
		alg crypto.Algorithm
		kty string
	}{
		{crypto.RSA2048, "RSA"},
		{crypto.ECDSAP256, "EC"},
	} {
		key, err := crypto.GenerateLockedKey(family.alg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(key.Destroy)
		jwk, err := crypto.PublicJWK(key.Public(), "")
		if err != nil {
			t.Fatal(err)
		}
		protected := family.kty + "-HSM"
		for _, tc := range []struct {
			name, url, create, read string
			want                    bool
		}{
			{"pool-create", pool, protected, "", true},
			{"pool-create-unprotected", pool, family.kty, "", false},
			{"pool-read", pool, "", protected, true},
			{"pool-read-unprotected", pool, "", family.kty, false},
			{"pool-fetch-public", pool, "id", protected, true},
			{"pool-fetch-unprotected", pool, "id", family.kty, false},
			{"pool-compatibility-only", pool, "der", "der", false},
			{"pool-der-native-read", pool, "der", protected, true},
			{"pool-der-cannot-override-type", pool, "der+plain", "", false},
			{"vault-create", vault, family.kty, "", true},
			{"vault-read", vault, "", family.kty, true},
			{"vault-hsm", vault, "", protected, true},
			{"vault-compatibility", vault, "der", "", true},
		} {
			t.Run(family.kty+"/"+tc.name, func(t *testing.T) {
				var creates, reads int
				client := &http.Client{Transport: existingKeyRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "gateway.test" {
						t.Fatal("unexpected endpoint")
					}
					k := map[string]any{}
					response := map[string]any{"key": k}
					var typ string
					switch {
					case req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/create") && tc.create != "":
						creates++
						typ = tc.create
						k["kid"] = tc.url + strings.TrimSuffix(req.URL.Path, "/create") + "/" + version
					case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/"+version) && tc.read != "":
						reads++
						typ = tc.read
						// A pinned GET need not repeat the optional key ID.
						k["key_ops"] = []string{"sign"}
					default:
						t.Fatalf("unexpected %s %s", req.Method, req.URL.Path)
					}
					if typ == "der" || typ == "der+plain" {
						response["der"] = base64.StdEncoding.EncodeToString(key.Public().DER)
						if typ == "der+plain" {
							typ = family.kty
						}
					}
					if typ != "id" && typ != "der" {
						k["kty"] = typ
						if family.kty == "RSA" {
							k["n"], k["e"] = jwk.N, jwk.E
						} else {
							k["crv"], k["x"], k["y"] = jwk.Crv, jwk.X, jwk.Y
						}
					}
					return existingKeyJSONResponse(req, response), nil
				})}
				b, err := NewSecure(tc.url, Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client), WithEndpoint("https://gateway.test"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(b.Destroy)
				var pub crypto.PublicKey
				if tc.create != "" {
					s, ref, e := b.GenerateManagedKey(context.Background(), family.alg)
					err = e
					if e == nil {
						pub = s.Public()
					} else if s != nil || ref.ID != "" {
						t.Fatal("rejection returned a key")
					}
				} else {
					s, e := b.SignerForKey(context.Background(), "application", version)
					err = e
					if e == nil {
						pub = s.Public()
					} else if s != nil {
						t.Fatal("rejection returned a signer")
					}
				}
				wantCreates, wantReads := 0, 0
				if tc.create != "" {
					wantCreates = 1
				}
				if tc.read != "" {
					wantReads = 1
				}
				if (err == nil) != tc.want || creates != wantCreates || reads != wantReads {
					t.Errorf("accepted=%v, want %v, creates=%d reads=%d err=%v", err == nil, tc.want, creates, reads, err)
				}
				if err == nil && !bytes.Equal(pub.DER, key.Public().DER) {
					t.Fatal("wrong public key")
				}
			})
		}
	}
}
