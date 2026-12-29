// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
)

// servedSessionLifecycle is the lifecycle of an HSM-shaped session: keys are
// named by opaque handles and the private half stays in the session. The real
// PKCS#11 driver over such a session is tested with the drivers under ee/kms.
type servedSessionLifecycle struct{ session *servedPKCS11Session }

var _ crypto.RemoteKeyLifecycle = servedSessionLifecycle{}

func (l servedSessionLifecycle) GenerateManagedKey(_ context.Context, alg crypto.Algorithm) (crypto.Signer, crypto.KeyRef, error) {
	handle, publicDER, err := l.session.GenerateKey(alg)
	if err != nil {
		return nil, crypto.KeyRef{}, err
	}
	return servedPublicSigner{alg: alg, der: publicDER}, crypto.KeyRef{ID: handle, Algorithm: alg}, nil
}

func (l servedSessionLifecycle) RotateKey(ctx context.Context, ref crypto.KeyRef) (crypto.Signer, crypto.KeyRef, error) {
	return l.GenerateManagedKey(ctx, ref.Algorithm)
}

func (l servedSessionLifecycle) RevokeKey(_ context.Context, ref crypto.KeyRef) error {
	return l.session.RevokeKey(ref.ID)
}

func (l servedSessionLifecycle) ZeroizeKey(_ context.Context, ref crypto.KeyRef) error {
	return l.session.ZeroizeKey(ref.ID)
}

// servedPublicSigner carries a generated key's public half; the served path
// signs nothing with it.
type servedPublicSigner struct {
	alg crypto.Algorithm
	der []byte
}

func (s servedPublicSigner) Public() crypto.PublicKey {
	return crypto.PublicKey{Algorithm: s.alg, DER: s.der}
}

func (s servedPublicSigner) Algorithm() crypto.Algorithm { return s.alg }

func (s servedPublicSigner) Sign([]byte, crypto.SignOptions) ([]byte, error) {
	return nil, fmt.Errorf("the served test signs nothing")
}

type servedPKCS11Session struct {
	mu   sync.Mutex
	keys map[string]*servedPKCS11Key
	seq  int
}

type servedPKCS11Key struct {
	signer         *crypto.LockedSigner
	nonExtractable bool
	revoked        bool
	zeroized       bool
}

func newServedPKCS11Session() *servedPKCS11Session {
	return &servedPKCS11Session{keys: map[string]*servedPKCS11Key{}}
}

func (s *servedPKCS11Session) GenerateKey(alg crypto.Algorithm) (string, []byte, error) {
	signer, err := crypto.GenerateLockedKey(alg)
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq++
	handle := "pkcs11://slot/0/object/" + hex.EncodeToString([]byte{byte(s.seq)}) // #nosec G115 -- bounded fixture/corpus value packing inside a test (CWE-190)
	s.keys[handle] = &servedPKCS11Key{signer: signer, nonExtractable: true}
	return handle, signer.Public().DER, nil
}

func (s *servedPKCS11Session) SignDigest(handle string, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	s.mu.Lock()
	key := s.keys[handle]
	s.mu.Unlock()
	if key == nil {
		return nil, fmt.Errorf("pkcs11: unknown object handle %q", handle)
	}
	if key.revoked {
		return nil, fmt.Errorf("pkcs11: key %q is revoked", handle)
	}
	if key.zeroized {
		return nil, fmt.Errorf("pkcs11: key %q is zeroized", handle)
	}
	return key.signer.SignDigest(digest, opts)
}

func (s *servedPKCS11Session) RevokeKey(handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[handle]
	if key == nil {
		return fmt.Errorf("pkcs11: unknown object handle %q", handle)
	}
	if key.zeroized {
		return fmt.Errorf("pkcs11: key %q is zeroized", handle)
	}
	key.revoked = true
	return nil
}

func (s *servedPKCS11Session) ZeroizeKey(handle string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.keys[handle]
	if key == nil {
		return fmt.Errorf("pkcs11: unknown object handle %q", handle)
	}
	key.zeroized = true
	key.signer.Destroy()
	delete(s.keys, handle)
	return nil
}

// alias names the key at old as name too.
func (s *servedPKCS11Session) alias(old, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[name] = s.keys[old]
	delete(s.keys, old)
}

func (s *servedPKCS11Session) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range s.keys {
		key.signer.Destroy()
	}
	s.keys = map[string]*servedPKCS11Key{}
	return nil
}

type servedPKCS11ManagedKeys struct {
	lc crypto.RemoteKeyLifecycle

	mu   sync.Mutex
	keys map[string]crypto.KeyRef
}

func newServedPKCS11ManagedKeys(lc crypto.RemoteKeyLifecycle) *servedPKCS11ManagedKeys {
	return &servedPKCS11ManagedKeys{lc: lc, keys: map[string]crypto.KeyRef{}}
}

func (s *servedPKCS11ManagedKeys) Generate(ctx context.Context, tenantID, _ string, alg crypto.Algorithm, _, _ string) (api.ManagedKey, error) {
	signer, ref, err := s.lc.GenerateManagedKey(ctx, alg)
	if err != nil {
		return api.ManagedKey{}, err
	}
	s.mu.Lock()
	s.keys[tenantID+"\x00"+ref.ID] = ref
	s.mu.Unlock()
	return api.ManagedKey{KeyID: ref.ID, Algorithm: ref.Algorithm, Version: 1, State: "active", PublicDER: signer.Public().DER}, nil
}

func (s *servedPKCS11ManagedKeys) Rotate(ctx context.Context, tenantID, _, keyID, _, _, _ string) (api.ManagedKey, error) {
	ref, err := s.ref(tenantID, keyID)
	if err != nil {
		return api.ManagedKey{}, err
	}
	signer, next, err := s.lc.RotateKey(ctx, ref)
	if err != nil {
		return api.ManagedKey{}, err
	}
	s.mu.Lock()
	delete(s.keys, tenantID+"\x00"+keyID)
	s.keys[tenantID+"\x00"+next.ID] = next
	s.mu.Unlock()
	return api.ManagedKey{KeyID: next.ID, Algorithm: next.Algorithm, Version: 2, State: "active", PublicDER: signer.Public().DER}, nil
}

func (s *servedPKCS11ManagedKeys) Revoke(ctx context.Context, tenantID, _, keyID, _, _, _ string) (api.ManagedKey, error) {
	ref, err := s.ref(tenantID, keyID)
	if err != nil {
		return api.ManagedKey{}, err
	}
	if err := s.lc.RevokeKey(ctx, ref); err != nil {
		return api.ManagedKey{}, err
	}
	return api.ManagedKey{KeyID: ref.ID, Algorithm: ref.Algorithm, Version: 2, State: "revoked"}, nil
}

func (s *servedPKCS11ManagedKeys) Zeroize(ctx context.Context, tenantID, _, keyID, _, _, _ string) (api.ManagedKey, error) {
	ref, err := s.ref(tenantID, keyID)
	if err != nil {
		return api.ManagedKey{}, err
	}
	if err := s.lc.ZeroizeKey(ctx, ref); err != nil {
		return api.ManagedKey{}, err
	}
	return api.ManagedKey{KeyID: ref.ID, Algorithm: ref.Algorithm, Version: 2, State: "zeroized"}, nil
}

func (s *servedPKCS11ManagedKeys) ref(tenantID, keyID string) (crypto.KeyRef, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref, ok := s.keys[tenantID+"\x00"+keyID]
	if !ok {
		return crypto.KeyRef{}, api.ErrManagedKeyUnknown
	}
	return ref, nil
}

// TestServedPKCS11ManagedKeyLifecycleCAPKEY01 proves CAP-KEY-01 through the
// running control-plane surface: an HSM-shaped lifecycle is wired through the managed
// key factory and the served API drives generate, rotate, revoke, and zeroize using
// only opaque HSM object handles and public metadata.
func TestServedPKCS11ManagedKeyLifecycleCAPKEY01(t *testing.T) {
	session := newServedPKCS11Session()
	t.Cleanup(func() { _ = session.Close() })
	lifecycle := servedSessionLifecycle{session: session}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ManagedKeyCustody = api.ManagedKeyCustodyConfiguration{Enabled: true, Provider: config.ManagedKeyProviderPKCS11}
		d.ManagedKeyFactory = func(md ManagedKeyServiceDeps) (api.ManagedKeyService, error) {
			if md.Log == nil || md.Idempotency == nil {
				t.Fatal("managed-key PKCS#11 factory did not receive event log and idempotency spine")
			}
			return newServedPKCS11ManagedKeys(lifecycle), nil
		}
	})
	token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "hsm-operator", []string{
		string(authz.KeysRead), string(authz.KeysWrite),
	})

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys", token, "pkcs11-key-generate", map[string]string{
		"provider":  config.ManagedKeyProviderPKCS11,
		"algorithm": string(crypto.RSA2048),
	})
	if code != http.StatusCreated {
		t.Fatalf("PKCS#11 managed-key generate = %d, want 201; body=%s", code, body)
	}
	generated := decodeManagedKey(t, body)
	if generated.KeyID == "" || generated.Algorithm != crypto.RSA2048 || generated.State != "active" || len(generated.PublicDER) == 0 {
		t.Fatalf("bad PKCS#11 generated key response: %+v", generated)
	}
	if !strings.HasPrefix(generated.KeyID, "pkcs11://") {
		t.Fatalf("PKCS#11 managed key id = %q, want opaque pkcs11 handle", generated.KeyID)
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/rotate", token, "pkcs11-key-rotate", map[string]string{
		"key_id": generated.KeyID,
	})
	if code != http.StatusOK {
		t.Fatalf("PKCS#11 managed-key rotate = %d, want 200; body=%s", code, body)
	}
	rotated := decodeManagedKey(t, body)
	if rotated.KeyID == "" || rotated.KeyID == generated.KeyID || rotated.State != "active" || len(rotated.PublicDER) == 0 {
		t.Fatalf("bad PKCS#11 rotated key response: %+v", rotated)
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/revoke", token, "pkcs11-key-revoke", map[string]string{
		"key_id": rotated.KeyID,
	})
	if code != http.StatusOK {
		t.Fatalf("PKCS#11 managed-key revoke = %d, want 200; body=%s", code, body)
	}
	revoked := decodeManagedKey(t, body)
	if revoked.State != "revoked" {
		t.Fatalf("PKCS#11 revoked state = %q, want revoked", revoked.State)
	}

	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys/zeroize", token, "pkcs11-key-zeroize", map[string]string{
		"key_id": rotated.KeyID,
	})
	if code != http.StatusOK {
		t.Fatalf("PKCS#11 managed-key zeroize = %d, want 200; body=%s", code, body)
	}
	zeroized := decodeManagedKey(t, body)
	if zeroized.State != "zeroized" {
		t.Fatalf("PKCS#11 zeroized state = %q, want zeroized", zeroized.State)
	}
}

// TestServedInHSMNonExtractableGenerationCAPKEY04 proves CAP-KEY-04 through the
// served generate verb: the private key is born behind an HSM object handle, the
// handler returns only public/key identity metadata, and the HSM-shaped session
// records the private object as non-extractable.
func TestServedInHSMNonExtractableGenerationCAPKEY04(t *testing.T) {
	session := newServedPKCS11Session()
	t.Cleanup(func() { _ = session.Close() })
	lifecycle := servedSessionLifecycle{session: session}

	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ManagedKeyCustody = api.ManagedKeyCustodyConfiguration{Enabled: true, Provider: config.ManagedKeyProviderPKCS11}
		d.ManagedKeyFactory = func(md ManagedKeyServiceDeps) (api.ManagedKeyService, error) {
			if md.Log == nil || md.Idempotency == nil {
				t.Fatal("managed-key PKCS#11 factory did not receive event log and idempotency spine")
			}
			return newServedPKCS11ManagedKeys(lifecycle), nil
		}
	})
	token := seedServedAPIToken(t, context.Background(), h.store, h.tenant, "hsm-operator", []string{
		string(authz.KeysRead), string(authz.KeysWrite),
	})

	code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/managed-keys", token, "pkcs11-key-generate-cap-key-04", map[string]string{
		"provider":  config.ManagedKeyProviderPKCS11,
		"algorithm": string(crypto.RSA2048),
	})
	if code != http.StatusCreated {
		t.Fatalf("PKCS#11 managed-key generate = %d, want 201; body=%s", code, body)
	}
	generated := decodeManagedKey(t, body)
	if !strings.HasPrefix(generated.KeyID, "pkcs11://") {
		t.Fatalf("PKCS#11 managed key id = %q, want opaque HSM object handle", generated.KeyID)
	}
	if generated.Extractable {
		t.Fatalf("served generated HSM key %q reported extractable=true", generated.KeyID)
	}
	assertManagedKeyResponseHasNoPrivateMaterial(t, body)

	session.mu.Lock()
	key := session.keys[generated.KeyID]
	nonExtractable := key != nil && key.nonExtractable
	session.mu.Unlock()
	if !nonExtractable {
		t.Fatalf("served generated HSM key %q was not recorded as non-extractable", generated.KeyID)
	}
}

func decodeManagedKey(t *testing.T, body []byte) api.ManagedKey {
	t.Helper()
	var key api.ManagedKey
	if err := json.Unmarshal(body, &key); err != nil {
		t.Fatalf("decode managed key: %v body=%s", err, body)
	}
	return key
}

func assertManagedKeyResponseHasNoPrivateMaterial(t *testing.T, body []byte) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		t.Fatalf("decode managed-key response fields: %v", err)
	}
	allowed := map[string]bool{
		"provider":    true,
		"key_id":      true,
		"algorithm":   true,
		"version":     true,
		"state":       true,
		"public_der":  true,
		"extractable": true,
	}
	if _, ok := fields["extractable"]; !ok {
		t.Fatalf("managed-key response must explicitly report extractable=false: %s", body)
	}
	var extractable bool
	if err := json.Unmarshal(fields["extractable"], &extractable); err != nil {
		t.Fatalf("decode managed-key extractable flag: %v", err)
	}
	if extractable {
		t.Fatalf("managed-key response must explicitly report extractable=false: %s", body)
	}
	for field := range fields {
		if !allowed[field] {
			t.Fatalf("managed-key response included non-public field %q: %s", field, body)
		}
		if field == "public_der" {
			continue
		}
		low := strings.ToLower(field + ":" + string(fields[field]))
		for _, forbidden := range []string{"private", "secret", "pem", "begin "} {
			if strings.Contains(low, forbidden) {
				t.Fatalf("managed-key response exposed private material marker %q in field %q: %s", forbidden, field, body)
			}
		}
	}
}
