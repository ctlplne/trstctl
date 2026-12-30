// SPDX-License-Identifier: LicenseRef-trstctl-EE

package azurekv

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// A managed key reference belongs to one named version in one vault. The
// transport endpoint may be a proxy but it never identifies the owner.
func TestManagedKeySigningPinsVaultNameAndVersion(t *testing.T) {
	const vault = "https://current.vault.azure.net"
	const id = vault + "/keys/application/02d016cd07024d81a52a1684ee24a53f"
	const stale = vault + "/keys/application/525d54a0d9d24d07b7be19af072aae39"
	const other = "https://prior.vault.azure.net/keys/application/02d016cd07024d81a52a1684ee24a53f"
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	jwk, err := crypto.PublicJWK(key.Public(), id)
	if err != nil {
		t.Fatal(err)
	}
	opts := crypto.SignOptions{Hash: crypto.SHA256}
	digest, err := crypto.Digest(opts.Hash, []byte("Azure managed signing contract"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := key.SignDigest(digest, opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ref, readID, signID string
		status, requests          int
		success                   bool
	}{
		{"exact", id, id, id, 200, 2, true},
		{"configured-default-port", id, id, id, 200, 2, true},
		{"returned-default-port", id, strings.Replace(id, vault, vault+":443", 1), strings.Replace(id, vault, vault+":443", 1), 200, 2, true},
		{"foreign-port", strings.Replace(id, vault, vault+":8443", 1), id, id, 200, 0, false},
		{"query", id + "?extra", id, id, 200, 0, false},
		{"fragment", id + "#extra", id, id, 200, 0, false},
		{"userinfo", strings.Replace(id, "://", "://somebody@", 1), id, id, 200, 0, false},
		{"case-insensitive", strings.ToUpper(id), id, strings.ToUpper(id), 200, 2, true},
		{"foreign-vault", other, id, id, 200, 0, false},
		{"missing-version", vault + "/keys/application", id, id, 200, 0, false},
		{"extra-path", id + "/more", id, id, 200, 0, false},
		{"read-different-name", id, strings.Replace(id, "application", "other", 1), id, 200, 1, false},
		{"read-different-vault", id, other, id, 200, 1, false},
		{"read-different-version", id, stale, id, 200, 1, false},
		{"pinned-optional-ids", id, "", "", 200, 2, true},
		{"sign-different-version", id, id, stale, 200, 2, false},
		{"unauthorized", id, id, id, 401, 2, false},
		{"denied", id, id, id, 403, 2, false},
		{"limited", id, id, id, 429, 2, false},
		{"unavailable", id, id, id, 503, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests int
			client := &http.Client{Transport: existingKeyRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method == http.MethodGet {
					return existingKeyJSONResponse(req, map[string]any{"key": map[string]any{
						"kid": tc.readID, "kty": "EC", "key_ops": []string{"sign"}, "crv": jwk.Crv, "x": jwk.X, "y": jwk.Y,
					}}), nil
				}
				if req.Method != http.MethodPost {
					return nil, fmt.Errorf("unexpected method %s", req.Method)
				}
				if tc.status != 200 {
					return jsonResponse(req, tc.status, map[string]any{"error": map[string]any{"code": "Refused"}}), nil
				}
				return existingKeyJSONResponse(req, map[string]any{"kid": tc.signID, "value": base64.RawURLEncoding.EncodeToString(sig)}), nil
			})}
			configured := vault
			if tc.name == "configured-default-port" {
				configured += ":443/"
			}
			b, err := NewSecure(configured, Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client), WithEndpoint("https://proxy.test"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Destroy)
			result, err := b.SignManagedDigest(context.Background(), crypto.KeyRef{ID: tc.ref, Algorithm: crypto.ECDSAP256}, digest, opts)
			if (err == nil) != tc.success || requests != tc.requests || (!tc.success && len(result) != 0) {
				t.Errorf("accepted=%v requests=%d, want accepted=%v requests=%d", err == nil, requests, tc.success, tc.requests)
			}
			if tc.success && crypto.VerifyDigest(key.Public(), digest, result, opts) != nil {
				t.Fatal("invalid signature")
			}
		})
	}
}

func TestManagedLifecycleRejectsForeignVaultBeforeAnyCall(t *testing.T) {
	client := &http.Client{Transport: existingKeyRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("contacted the new vault with the old vault's key ID")
		return nil, nil
	})}
	b, err := NewSecure("https://current.vault.azure.net", Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	ctx := context.Background()
	ref := crypto.KeyRef{ID: "https://old.vault.azure.net/keys/application/02d016cd07024d81a52a1684ee24a53f", Algorithm: crypto.ECDSAP256}
	if _, _, err := b.ForKeyTenant("tenant-a").RotateKeyForOperation(ctx, "rotate", ref); err == nil {
		t.Error("rotation accepted a foreign ID")
	}
	if err := b.RevokeKeyForOperation(ctx, "revoke", ref); err == nil {
		t.Error("revocation accepted a foreign ID")
	}
	if err := b.ZeroizeKeyForOperation(ctx, "delete", ref); err == nil {
		t.Error("deletion accepted a foreign ID")
	}
}

func TestAzureCreationAndLatestLookupRequireAVersion(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	jwk, err := crypto.PublicJWK(key.Public(), "")
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: existingKeyRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		return existingKeyJSONResponse(req, map[string]any{"key": map[string]any{"key_ops": []string{"sign"}, "kty": "EC", "crv": jwk.Crv, "x": jwk.X, "y": jwk.Y}}), nil
	})}
	b, err := NewSecure("https://current.vault.azure.net", Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Destroy)
	if _, err := b.SignerForKey(context.Background(), "application", ""); err == nil {
		t.Error("latest lookup accepted an unbound version")
	}
	if _, _, err := b.GenerateManagedKey(context.Background(), crypto.ECDSAP256); err == nil {
		t.Error("creation accepted an unbound version")
	}
}

// A response for another version cannot prove the requested key was
// disabled. Check the identity on date readback as well.
func TestManagedKeyReadbackChecksTheReportedIdentity(t *testing.T) {
	const vault = "https://current.vault.azure.net"
	const keyID = vault + "/keys/application/02d016cd07024d81a52a1684ee24a53f"
	const stale = vault + "/keys/application/525d54a0d9d24d07b7be19af072aae39"
	ref := crypto.KeyRef{ID: keyID, Algorithm: crypto.ECDSAP256}
	for _, tc := range []struct {
		operation        string
		reads, mutations int
	}{
		{"before-disable", 1, 0},
		{"after-disable", 2, 1},
		{"delete", 1, 0},
		{"creation-date", 1, 0},
		{"purge-date", 2, 0},
	} {
		t.Run(tc.operation, func(t *testing.T) {
			var reads, mutations int
			client := &http.Client{Transport: existingKeyRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != "GET" {
					mutations++
					return existingKeyJSONResponse(req, map[string]any{}), nil
				}
				reads++
				if tc.operation == "purge-date" {
					if reads == 1 {
						return jsonResponse(req, http.StatusNotFound, map[string]any{}), nil
					}
					return existingKeyJSONResponse(req, map[string]any{"recoveryId": vault + "/deletedkeys/other", "scheduledPurgeDate": 1760000000}), nil
				}
				kid, enabled := stale, false
				if tc.operation == "delete" {
					kid = strings.Replace(stale, "/application/", "/other/", 1)
				}
				if tc.operation == "after-disable" && reads == 1 {
					kid = keyID
					enabled = true
				}
				return existingKeyJSONResponse(req, map[string]any{"key": map[string]any{"kid": kid}, "attributes": map[string]any{"enabled": enabled, "created": 1700000000}}), nil
			})}
			b, err := NewSecure(vault, Credentials{BearerToken: []byte("fixture")}, WithHTTPClient(client))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(b.Destroy)
			switch tc.operation {
			case "delete":
				err = b.ZeroizeKeyForOperation(context.Background(), "delete", ref)
			case "creation-date", "purge-date":
				_, err = b.KeyDates(context.Background(), ref)
			default:
				err = b.RevokeKeyForOperation(context.Background(), "disable", ref)
			}
			if err == nil || reads != tc.reads || mutations != tc.mutations {
				t.Errorf("accepted=%t reads=%d mutations=%d", err == nil, reads, mutations)
			}
		})
	}
}
