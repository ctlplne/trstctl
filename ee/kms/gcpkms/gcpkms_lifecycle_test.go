// SPDX-License-Identifier: LicenseRef-trstctl-EE

package gcpkms

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func TestRemoteKeyLifecycle(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	b := New("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("gcp-token")},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	var _ crypto.RemoteKeyLifecycle = b

	ctx := context.Background()
	signer, ref, err := b.GenerateManagedKey(ctx, crypto.RSA2048)
	if err != nil {
		t.Fatalf("generate managed key: %v", err)
	}
	if signer.Public().Algorithm != crypto.RSA2048 || len(signer.Public().DER) == 0 {
		t.Fatalf("generate returned bad public key: %+v", signer.Public())
	}
	if !strings.HasPrefix(ref.ID, "projects/p/locations/us/keyRings/trstctl/cryptoKeys/") {
		t.Fatalf("managed key id = %q, want Cloud KMS key-version id", ref.ID)
	}

	_, next, err := b.RotateKey(ctx, ref)
	if err != nil {
		t.Fatalf("rotate managed key: %v", err)
	}
	if next.ID == ref.ID {
		t.Fatal("rotate returned the original key version")
	}
	if err := b.RevokeKey(ctx, next); err != nil {
		t.Fatalf("revoke managed key: %v", err)
	}
	if !doer.disabled(next.ID) {
		t.Fatalf("Cloud KMS key version %q was not disabled on revoke", next.ID)
	}
	if err := b.ZeroizeKey(ctx, next); err != nil {
		t.Fatalf("zeroize managed key: %v", err)
	}
	if !doer.destroyed(next.ID) {
		t.Fatalf("Cloud KMS key version %q was not destroyed on zeroize", next.ID)
	}
}

func TestOperationAwareLifecycleReconcilesAmbiguousProviderEffects(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	b := New("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("gcp-token")},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	var lifecycle crypto.OperationAwareRemoteKeyLifecycle = b
	ctx := context.Background()

	doer.loseCreateResponse = true
	if _, _, err := lifecycle.GenerateManagedKeyForOperation(ctx, "gcp-generate-op", crypto.RSA2048); err == nil {
		t.Fatal("generate returned success after the provider response was lost")
	}
	createdID := doer.lastCreatedID()
	if doer.createEffects != 1 {
		t.Fatalf("create effects after ambiguous response = %d, want 1", doer.createEffects)
	}
	signer, ref, err := lifecycle.GenerateManagedKeyForOperation(ctx, "gcp-generate-op", crypto.RSA2048)
	if err != nil {
		t.Fatalf("reconcile generated key: %v", err)
	}
	_, replay, err := lifecycle.GenerateManagedKeyForOperation(ctx, "gcp-generate-op", crypto.RSA2048)
	if err != nil {
		t.Fatalf("replay generated key: %v", err)
	}
	if ref.ID != createdID || replay != ref || doer.createEffects != 1 {
		t.Fatalf("generate refs/effects = %+v/%+v/%d, provider created %q", ref, replay, doer.createEffects, createdID)
	}
	if len(signer.Public().DER) == 0 {
		t.Fatal("reconciled signer returned no provider public key")
	}

	doer.loseCreateResponse = true
	if _, _, err := lifecycle.RotateKeyForOperation(ctx, "gcp-rotate-op", ref); err == nil {
		t.Fatal("rotate returned success after the provider response was lost")
	}
	rotatedID := doer.lastCreatedID()
	_, rotated, err := lifecycle.RotateKeyForOperation(ctx, "gcp-rotate-op", ref)
	if err != nil {
		t.Fatalf("reconcile rotated key: %v", err)
	}
	_, rotatedReplay, err := lifecycle.RotateKeyForOperation(ctx, "gcp-rotate-op", ref)
	if err != nil {
		t.Fatalf("replay rotated key: %v", err)
	}
	if rotated.ID != rotatedID || rotatedReplay != rotated || doer.createEffects != 2 {
		t.Fatalf("rotate refs/effects = %+v/%+v/%d, provider created %q", rotated, rotatedReplay, doer.createEffects, rotatedID)
	}

	doer.loseDisableResponse = true
	if err := lifecycle.RevokeKeyForOperation(ctx, "gcp-revoke-op", rotated); err == nil {
		t.Fatal("revoke returned success after the provider response was lost")
	}
	if err := lifecycle.RevokeKeyForOperation(ctx, "gcp-revoke-op", rotated); err != nil {
		t.Fatalf("reconcile revoked key: %v", err)
	}
	if err := lifecycle.RevokeKeyForOperation(ctx, "gcp-revoke-op", rotated); err != nil {
		t.Fatalf("replay revoked key: %v", err)
	}
	if doer.disableEffects != 1 {
		t.Fatalf("disable effects = %d, want 1", doer.disableEffects)
	}

	doer.loseDestroyResponse = true
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "gcp-zeroize-op", rotated); err == nil {
		t.Fatal("zeroize returned success after the provider response was lost")
	}
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "gcp-zeroize-op", rotated); err != nil {
		t.Fatalf("reconcile zeroized key: %v", err)
	}
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "gcp-zeroize-op", rotated); err != nil {
		t.Fatalf("replay zeroized key: %v", err)
	}
	if doer.destroyEffects != 1 {
		t.Fatalf("destroy effects = %d, want 1", doer.destroyEffects)
	}
}

type lifecycleDoer struct {
	t                   *testing.T
	token               string
	mu                  sync.Mutex
	keys                map[string]*lifecycleKey
	lastVersion         string
	createEffects       int
	disableEffects      int
	destroyEffects      int
	loseCreateResponse  bool
	loseDisableResponse bool
	loseDestroyResponse bool
}

type lifecycleKey struct {
	signer    *crypto.LockedSigner
	disabled  bool
	destroyed bool
	labels    map[string]string
	created   time.Time
}

func newLifecycleDoer(t *testing.T, token string) *lifecycleDoer {
	t.Helper()
	d := &lifecycleDoer{t: t, token: token, keys: map[string]*lifecycleKey{}}
	t.Cleanup(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, key := range d.keys {
			key.signer.Destroy()
		}
	})
	return d
}

func (d *lifecycleDoer) Do(req *http.Request) (*http.Response, error) {
	if req.Header.Get("Authorization") != "Bearer "+d.token {
		return jsonResponse(req, http.StatusUnauthorized, map[string]any{"error": map[string]any{"code": 401, "status": "UNAUTHENTICATED"}}), nil
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
	}
	path := strings.TrimPrefix(req.URL.Path, "/v1/")
	path = strings.TrimPrefix(path, "/")
	switch {
	case req.Method == http.MethodPost && strings.HasSuffix(path, "/cryptoKeys"):
		response := d.create(req, path, body)
		if response.StatusCode/100 == 2 && d.consumeLostCreateResponse() {
			return nil, fmt.Errorf("gcp emulator: response lost after create effect")
		}
		return response, nil
	case req.Method == http.MethodGet && strings.HasSuffix(path, "/publicKey"):
		return d.publicKey(req, path), nil
	case req.Method == http.MethodGet && strings.Contains(path, "/cryptoKeyVersions/"):
		return d.versionState(req, path), nil
	case req.Method == http.MethodGet && strings.Contains(path, "/cryptoKeys/"):
		return d.cryptoKey(req, path), nil
	case req.Method == http.MethodPatch && strings.Contains(path, "/cryptoKeyVersions/"):
		response := d.disable(req, path)
		if response.StatusCode/100 == 2 && d.consumeLostDisableResponse() {
			return nil, fmt.Errorf("gcp emulator: response lost after disable effect")
		}
		return response, nil
	case req.Method == http.MethodPost && strings.HasSuffix(path, ":destroy"):
		response := d.destroy(req, path)
		if response.StatusCode/100 == 2 && d.consumeLostDestroyResponse() {
			return nil, fmt.Errorf("gcp emulator: response lost after destroy effect")
		}
		return response, nil
	default:
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}}), nil
	}
}

func (d *lifecycleDoer) create(req *http.Request, path string, body []byte) *http.Response {
	keyID := req.URL.Query().Get("cryptoKeyId")
	if keyID == "" {
		return jsonResponse(req, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": 400, "status": "INVALID_ARGUMENT"}})
	}
	var in struct {
		Purpose         string `json:"purpose"`
		VersionTemplate struct {
			Algorithm string `json:"algorithm"`
		} `json:"versionTemplate"`
		Labels map[string]string `json:"labels"`
	}
	_ = json.Unmarshal(body, &in)
	if in.Purpose != "ASYMMETRIC_SIGN" || in.VersionTemplate.Algorithm != "RSA_SIGN_PKCS1_2048_SHA256" {
		return jsonResponse(req, http.StatusBadRequest, map[string]any{"error": map[string]any{"code": 400, "status": "INVALID_ARGUMENT"}})
	}
	signer, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		return jsonResponse(req, http.StatusInternalServerError, map[string]any{"error": map[string]any{"code": 500, "status": "INTERNAL"}})
	}
	cryptoKey := path + "/" + keyID
	versionName := cryptoKey + "/cryptoKeyVersions/1"
	d.mu.Lock()
	d.keys[versionName] = &lifecycleKey{signer: signer, labels: in.Labels, created: time.Date(2026, 11, 13, 5, 0, d.createEffects+1, 0, time.UTC)}
	d.lastVersion = versionName
	d.createEffects++
	d.mu.Unlock()
	return jsonResponse(req, http.StatusOK, map[string]string{"name": cryptoKey})
}

func (d *lifecycleDoer) cryptoKey(req *http.Request, path string) *http.Response {
	d.mu.Lock()
	key := d.keys[path+"/cryptoKeyVersions/1"]
	d.mu.Unlock()
	if key == nil {
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}})
	}
	return jsonResponse(req, http.StatusOK, map[string]any{"name": path, "labels": key.labels})
}

func (d *lifecycleDoer) versionState(req *http.Request, path string) *http.Response {
	d.mu.Lock()
	key := d.keys[path]
	d.mu.Unlock()
	if key == nil {
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}})
	}
	state := "ENABLED"
	if key.disabled {
		state = "DISABLED"
	}
	resource := map[string]string{"name": path, "state": state, "createTime": key.created.Format(time.RFC3339Nano)}
	if key.destroyed {
		resource["state"] = "DESTROY_SCHEDULED"
		resource["destroyTime"] = key.created.Add(24 * time.Hour).Format(time.RFC3339Nano)
	}
	return jsonResponse(req, http.StatusOK, resource)
}

func (d *lifecycleDoer) publicKey(req *http.Request, path string) *http.Response {
	versionName := strings.TrimSuffix(path, "/publicKey")
	d.mu.Lock()
	key := d.keys[versionName]
	d.mu.Unlock()
	if key == nil || key.destroyed {
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}})
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: key.signer.Public().DER})
	return jsonResponse(req, http.StatusOK, map[string]string{"pem": string(pemBytes)})
}

func (d *lifecycleDoer) disable(req *http.Request, path string) *http.Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := d.keys[path]
	if key == nil || key.destroyed {
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}})
	}
	key.disabled = true
	d.disableEffects++
	return jsonResponse(req, http.StatusOK, map[string]string{"name": path, "state": "DISABLED"})
}

func (d *lifecycleDoer) destroy(req *http.Request, path string) *http.Response {
	versionName := strings.TrimSuffix(path, ":destroy")
	d.mu.Lock()
	defer d.mu.Unlock()
	key := d.keys[versionName]
	if key == nil {
		return jsonResponse(req, http.StatusNotFound, map[string]any{"error": map[string]any{"code": 404, "status": "NOT_FOUND"}})
	}
	key.destroyed = true
	d.destroyEffects++
	return jsonResponse(req, http.StatusOK, map[string]string{"name": versionName, "state": "DESTROY_SCHEDULED"})
}

func (d *lifecycleDoer) consumeLostCreateResponse() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	lost := d.loseCreateResponse
	d.loseCreateResponse = false
	return lost
}

func (d *lifecycleDoer) consumeLostDisableResponse() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	lost := d.loseDisableResponse
	d.loseDisableResponse = false
	return lost
}

func (d *lifecycleDoer) consumeLostDestroyResponse() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	lost := d.loseDestroyResponse
	d.loseDestroyResponse = false
	return lost
}

func (d *lifecycleDoer) lastCreatedID() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.lastVersion
}

func (d *lifecycleDoer) disabled(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := d.keys[id]
	return key != nil && key.disabled
}

func (d *lifecycleDoer) destroyed(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := d.keys[id]
	return key != nil && key.destroyed
}

func jsonResponse(req *http.Request, code int, v any) *http.Response {
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(v)
	return &http.Response{
		StatusCode: code,
		Status:     http.StatusText(code),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(&buf),
		Request:    req,
	}
}

// A168-L1: a key created for a tenant carries that tenant as a label, in the
// same create request, so tenants sharing one key ring tell their keys apart
// in a reconciliation round. Without a tenant, or with one outside Cloud
// KMS's label grammar, no label is added and the create still succeeds.
func TestTenantScopedLifecycleLabelsTheKeysTenantA168L1(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	b := New("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("gcp-token")},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	var scoper crypto.KeyTenantScoper = b
	ctx := context.Background()
	const tenant = "11111111-2222-4333-8444-555555555555"
	scoped := scoper.ForKeyTenant(tenant)
	_, ref, err := scoped.GenerateManagedKeyForOperation(ctx, "a168l1-generate", crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	_, rotated, err := scoped.RotateKeyForOperation(ctx, "a168l1-rotate", ref)
	if err != nil {
		t.Fatal(err)
	}
	_, unscoped, err := b.GenerateManagedKeyForOperation(ctx, "a168l1-unscoped", crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	_, odd, err := b.ForKeyTenant("Tenant With Spaces").GenerateManagedKeyForOperation(ctx, "a168l1-odd", crypto.RSA2048)
	if err != nil {
		t.Fatalf("a tenant outside the label grammar failed the create: %v", err)
	}
	labelsOf := func(id string) map[string]string {
		doer.mu.Lock()
		defer doer.mu.Unlock()
		return doer.keys[id].labels
	}
	for _, id := range []string{ref.ID, rotated.ID} {
		if labels := labelsOf(id); labels["trstctl-tenant"] != tenant {
			t.Fatalf("key %s labels = %v, want trstctl-tenant=%s", id, labels, tenant)
		}
	}
	for _, id := range []string{unscoped.ID, odd.ID} {
		if labels := labelsOf(id); labels["trstctl-tenant"] != "" {
			t.Fatalf("key %s carries a tenant label: %v", id, labels)
		}
	}
	if err := scoped.RevokeKeyForOperation(ctx, "a168l1-revoke", rotated); err != nil {
		t.Fatal(err)
	}
	if doer.disableEffects != 1 {
		t.Fatalf("disable effects = %d, want 1", doer.disableEffects)
	}
}

// countingTokenSource is a workload identity token source that hands out one
// token and counts what it mints and what the backend wipes.
type countingTokenSource struct {
	mu     sync.Mutex
	token  string
	err    error
	minted int
	wiped  int
}

func (s *countingTokenSource) Token(context.Context) ([]byte, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, func() {}, s.err
	}
	s.minted++
	return []byte(s.token), func() {
		s.mu.Lock()
		s.wiped++
		s.mu.Unlock()
	}, nil
}

// A169-L1: the backend authorizes every Cloud KMS request with a token from
// the workload identity source and wipes it once the request is authorized; a
// source that cannot mint fails the request before anything is sent; exactly
// one credential is accepted.
func TestTokenSourceAuthorizesEachRequestA169L1(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	source := &countingTokenSource{token: "gcp-token"}
	b, err := NewSecure("projects/p/locations/us/keyRings/trstctl", Credentials{TokenSource: source},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := b.GenerateManagedKeyForOperation(ctx, "a169l1-generate", crypto.RSA2048); err != nil {
		t.Fatalf("generate through the token source: %v", err)
	}
	source.mu.Lock()
	minted, wiped := source.minted, source.wiped
	source.mu.Unlock()
	if minted < 2 || wiped != minted {
		t.Fatalf("tokens minted %d, wiped %d; want one per request, each wiped", minted, wiped)
	}
	effects := doer.createEffects
	source.mu.Lock()
	source.err = errors.New("sts unavailable")
	source.mu.Unlock()
	if _, _, err := b.GenerateManagedKeyForOperation(ctx, "a169l1-refused", crypto.RSA2048); err == nil ||
		!strings.Contains(err.Error(), "workload identity token") || doer.createEffects != effects {
		t.Fatalf("generate with a failing source = %v (creates %d -> %d); want refused before sending", err, effects, doer.createEffects)
	}
	if _, err := NewSecure("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("x"), TokenSource: source}); err == nil {
		t.Fatal("both a bearer token and a token source were accepted")
	}
	if _, err := NewSecure("projects/p/locations/us/keyRings/trstctl", Credentials{}); err == nil {
		t.Fatal("no credential was accepted")
	}
}

// A168-L3: the backend reports the key version's own dates — Cloud KMS's
// createTime, and its destroyTime once destruction is scheduled.
func TestKeyDatesAreTheProvidersOwnA168L3(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	b := New("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("gcp-token")},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	var dater crypto.RemoteKeyDater = b
	ctx := context.Background()
	_, ref, err := b.GenerateManagedKeyForOperation(ctx, "a168l3-generate", crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	created := time.Date(2026, 11, 13, 5, 0, 1, 0, time.UTC)
	if dates, err := dater.KeyDates(ctx, ref); err != nil || !dates.Created.Equal(created) || !dates.DeletionScheduled.IsZero() {
		t.Fatalf("dates of an enabled version = %+v %v, want created %s", dates, err, created)
	}
	if err := b.ZeroizeKeyForOperation(ctx, "a168l3-zeroize", ref); err != nil {
		t.Fatal(err)
	}
	if dates, err := dater.KeyDates(ctx, ref); err != nil || !dates.Created.Equal(created) || !dates.DeletionScheduled.Equal(created.Add(24*time.Hour)) {
		t.Fatalf("dates of a version scheduled for destruction = %+v %v", dates, err)
	}
	if _, err := dater.KeyDates(ctx, crypto.KeyRef{ID: "projects/p/locations/us/keyRings/trstctl/cryptoKeys/missing/cryptoKeyVersions/1"}); err == nil {
		t.Fatal("a missing version reported dates")
	}
}

// M0016: a key found under the deterministic operation name is adopted only
// when it carries the requesting tenant's label.
func TestOperationKeyOfAnotherTenantIsNotAdoptedM0016(t *testing.T) {
	doer := newLifecycleDoer(t, "gcp-token")
	b := New("projects/p/locations/us/keyRings/trstctl", Credentials{BearerToken: []byte("gcp-token")},
		WithEndpoint("https://cloudkms.test/v1"), WithHTTPClient(doer), WithOpTimeout(0))
	ctx := context.Background()
	const tenantA = "11111111-2222-4333-8444-555555555555"
	const tenantB = "99999999-2222-4333-8444-555555555555"
	_, ref, err := b.ForKeyTenant(tenantA).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ForKeyTenant(tenantB).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.RSA2048); err == nil {
		t.Fatal("a key labeled for another tenant was adopted")
	}
	_, replay, err := b.ForKeyTenant(tenantA).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.RSA2048)
	if err != nil || replay != ref {
		t.Fatalf("same-tenant replay = %+v, %v; want %+v", replay, err, ref)
	}
}
