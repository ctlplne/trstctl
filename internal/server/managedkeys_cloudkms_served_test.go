// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

const (
	servedAzureVaultURL = "https://trstctl-test.managedhsm.azure.net"
	servedGCPParent     = "projects/p/locations/l/keyRings/r"
)

// servedCloudLifecycle names generated keys under a cloud provider's prefix, as
// its driver does. The drivers themselves are tested under ee/kms against fake
// services.
type servedCloudLifecycle struct {
	servedSessionLifecycle
	prefix string
}

func (l servedCloudLifecycle) GenerateManagedKey(ctx context.Context, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	signer, ref, err := l.servedSessionLifecycle.GenerateManagedKey(ctx, alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	l.session.alias(ref.ID, l.prefix+ref.ID[strings.LastIndex(ref.ID, "/")+1:])
	ref.ID = l.prefix + ref.ID[strings.LastIndex(ref.ID, "/")+1:]
	return signer, ref, nil
}

func (l servedCloudLifecycle) RotateKey(ctx context.Context, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	return l.GenerateManagedKey(ctx, ref.Algorithm)
}

// TestServedCloudKMSManagedKeyLifecycleCAPKEY02 proves CAP-KEY-02 through the
// running control-plane surface: Azure Key Vault HSM and GCP Cloud KMS shaped
// lifecycles are wired through crypto.RemoteKeyLifecycle and the served API drives generate,
// rotate, revoke, and zeroize using only opaque cloud-KMS key handles.
func TestServedCloudKMSManagedKeyLifecycleCAPKEY02(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		prefix   string
	}{
		{
			name:     "azure-key-vault-hsm",
			provider: config.ManagedKeyProviderAzureKeyVault,
			prefix:   servedAzureVaultURL + "/keys/",
		},
		{
			name:     "gcp-kms",
			provider: config.ManagedKeyProviderGCPKMS,
			prefix:   servedGCPParent + "/cryptoKeys/",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			session := newServedPKCS11Session()
			t.Cleanup(func() { _ = session.Close() })
			lifecycle := servedCloudLifecycle{servedSessionLifecycle: servedSessionLifecycle{session: session}, prefix: tc.prefix}
			h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
				d.ManagedKeyCustody = api.ManagedKeyCustodyConfiguration{Enabled: true, Provider: tc.provider}
				d.ManagedKeyFactory = func(md ManagedKeyServiceDeps) (api.ManagedKeyService, error) {
					if md.Log == nil || md.Idempotency == nil {
						t.Fatal("managed-key cloud KMS factory did not receive event log and idempotency spine")
					}
					return newServedPKCS11ManagedKeys(lifecycle), nil
				}
			})
			token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "cloud-kms-operator", []string{
				string(authz.KeysRead), string(authz.KeysWrite),
			})

			code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys", token, tc.name+"-generate", map[string]string{
				"provider":  tc.provider,
				"algorithm": string(crypto.RSA2048),
			})
			if code != http.StatusCreated {
				t.Fatalf("%s managed-key generate = %d, want 201; body=%s", tc.name, code, body)
			}
			generated := decodeManagedKey(t, body)
			if generated.KeyID == "" || generated.Algorithm != crypto.RSA2048 || generated.State != "active" || len(generated.PublicDER) == 0 {
				t.Fatalf("bad %s generated key response: %+v", tc.name, generated)
			}
			if !strings.HasPrefix(generated.KeyID, tc.prefix) {
				t.Fatalf("%s managed key id = %q, want opaque provider handle prefix %q", tc.name, generated.KeyID, tc.prefix)
			}

			code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/rotate", token, tc.name+"-rotate", map[string]string{
				"key_id": generated.KeyID,
			})
			if code != http.StatusOK {
				t.Fatalf("%s managed-key rotate = %d, want 200; body=%s", tc.name, code, body)
			}
			rotated := decodeManagedKey(t, body)
			if rotated.KeyID == "" || rotated.KeyID == generated.KeyID || rotated.State != "active" || len(rotated.PublicDER) == 0 {
				t.Fatalf("bad %s rotated key response: %+v", tc.name, rotated)
			}

			code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/revoke", token, tc.name+"-revoke", map[string]string{
				"key_id": rotated.KeyID,
			})
			if code != http.StatusOK {
				t.Fatalf("%s managed-key revoke = %d, want 200; body=%s", tc.name, code, body)
			}
			revoked := decodeManagedKey(t, body)
			if revoked.State != "revoked" {
				t.Fatalf("%s revoked state = %q, want revoked", tc.name, revoked.State)
			}

			code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/zeroize", token, tc.name+"-zeroize", map[string]string{
				"key_id": rotated.KeyID,
			})
			if code != http.StatusOK {
				t.Fatalf("%s managed-key zeroize = %d, want 200; body=%s", tc.name, code, body)
			}
			zeroized := decodeManagedKey(t, body)
			if zeroized.State != "deletion_pending" {
				t.Fatalf("%s deletion state = %q, want deletion_pending", tc.name, zeroized.State)
			}
		})
	}
}
