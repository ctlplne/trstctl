// SPDX-License-Identifier: LicenseRef-trstctl-EE

package awskms_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/ee/kms/awskms"
	"trstctl.com/trstctl/internal/crypto"
)

// TestOperationAwareLifecycleReconcilesAmbiguousProviderEffects models the
// dangerous window precisely: KMS applies a mutation, but the response is lost
// before the signer can journal it. Every replay must bind/confirm provider state
// without creating or mutating a second time.
func TestOperationAwareLifecycleReconcilesAmbiguousProviderEffects(t *testing.T) {
	f := newOperationKMS(t)
	b := awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
		awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()), awskms.WithOpTimeout(0))
	var lifecycle crypto.OperationAwareRemoteKeyLifecycle = b
	ctx := context.Background()

	f.loseCreateResponse = true
	if _, _, err := lifecycle.GenerateManagedKeyForOperation(ctx, "aws-generate-op", crypto.ECDSAP256); err == nil {
		t.Fatal("generate returned success after the provider response was lost")
	}
	createdID := f.lastCreated()
	if got := f.createEffects(); got != 1 {
		t.Fatalf("CreateKey effects after ambiguous response = %d, want 1", got)
	}
	signer, ref, err := lifecycle.GenerateManagedKeyForOperation(ctx, "aws-generate-op", crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("reconcile generated key: %v", err)
	}
	if ref.ID != createdID {
		t.Fatalf("reconciled ref = %q, provider created %q", ref.ID, createdID)
	}
	_, replayRef, err := lifecycle.GenerateManagedKeyForOperation(ctx, "aws-generate-op", crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("replay generated key: %v", err)
	}
	if replayRef != ref || f.createEffects() != 1 {
		t.Fatalf("generate replay ref/effects = %+v/%d, want %+v/1", replayRef, f.createEffects(), ref)
	}
	if len(signer.Public().DER) == 0 {
		t.Fatal("reconciled signer returned no provider public key")
	}

	f.loseCreateResponse = true
	if _, _, err := lifecycle.RotateKeyForOperation(ctx, "aws-rotate-op", ref); err == nil {
		t.Fatal("rotate returned success after the provider response was lost")
	}
	rotatedID := f.lastCreated()
	_, rotated, err := lifecycle.RotateKeyForOperation(ctx, "aws-rotate-op", ref)
	if err != nil {
		t.Fatalf("reconcile rotated key: %v", err)
	}
	_, rotatedReplay, err := lifecycle.RotateKeyForOperation(ctx, "aws-rotate-op", ref)
	if err != nil {
		t.Fatalf("replay rotated key: %v", err)
	}
	if rotated.ID != rotatedID || rotatedReplay != rotated || f.createEffects() != 2 {
		t.Fatalf("rotate refs/effects = %+v/%+v/%d, provider created %q", rotated, rotatedReplay, f.createEffects(), rotatedID)
	}

	f.loseDisableResponse = true
	if err := lifecycle.RevokeKeyForOperation(ctx, "aws-revoke-op", rotated); err == nil {
		t.Fatal("revoke returned success after the provider response was lost")
	}
	if err := lifecycle.RevokeKeyForOperation(ctx, "aws-revoke-op", rotated); err != nil {
		t.Fatalf("reconcile revoked key: %v", err)
	}
	if err := lifecycle.RevokeKeyForOperation(ctx, "aws-revoke-op", rotated); err != nil {
		t.Fatalf("replay revoked key: %v", err)
	}
	if got := f.disableEffects; got != 1 {
		t.Fatalf("DisableKey effects = %d, want 1", got)
	}

	f.loseDeleteResponse = true
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "aws-zeroize-op", rotated); err == nil {
		t.Fatal("zeroize returned success after the provider response was lost")
	}
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "aws-zeroize-op", rotated); err != nil {
		t.Fatalf("reconcile zeroized key: %v", err)
	}
	if err := lifecycle.ZeroizeKeyForOperation(ctx, "aws-zeroize-op", rotated); err != nil {
		t.Fatalf("replay zeroized key: %v", err)
	}
	if got := f.deleteEffects; got != 1 {
		t.Fatalf("ScheduleKeyDeletion effects = %d, want 1", got)
	}
}

type operationKMSKey struct {
	signer  *crypto.LockedSigner
	spec    string
	tags    map[string]string
	state   string
	created time.Time
	deletes time.Time
}

type operationKMS struct {
	srv *httptest.Server
	mu  sync.Mutex

	keys                map[string]*operationKMSKey
	aliases             map[string]string
	listKeysCalls       int
	listTagsCalls       int
	n                   int
	disableEffects      int
	deleteEffects       int
	loseCreateResponse  bool
	loseDisableResponse bool
	loseDeleteResponse  bool
}

func newOperationKMS(t *testing.T) *operationKMS {
	t.Helper()
	f := &operationKMS{keys: map[string]*operationKMSKey{}, aliases: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(func() {
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, key := range f.keys {
			if key.signer != nil {
				key.signer.Destroy()
			}
		}
	})
	return f
}

func (f *operationKMS) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if !verifySigV4(r, body, testAK, testSK) {
		http.Error(w, `{"__type":"SignatureDoesNotMatch"}`, http.StatusForbidden)
		return
	}
	var in struct {
		KeyID    string `json:"KeyId"`
		KeySpec  string `json:"KeySpec"`
		KeyUsage string `json:"KeyUsage"`
		Tags     []struct {
			Key   string `json:"TagKey"`
			Value string `json:"TagValue"`
		} `json:"Tags"`
		AliasName   string `json:"AliasName"`
		TargetKeyID string `json:"TargetKeyId"`
	}
	_ = json.Unmarshal(body, &in)
	switch r.Header.Get("X-Amz-Target") {
	case "TrentService.ListKeys":
		f.listKeys(w)
	case "TrentService.ListResourceTags":
		f.listTags(w, in.KeyID)
	case "TrentService.CreateAlias":
		f.createAlias(w, in.AliasName, in.TargetKeyID)
	case "TrentService.CreateKey":
		f.create(w, in)
	case "TrentService.DescribeKey":
		f.describe(w, in.KeyID)
	case "TrentService.GetPublicKey":
		f.publicKey(w, in.KeyID)
	case "TrentService.DisableKey":
		f.disable(w, in.KeyID)
	case "TrentService.ScheduleKeyDeletion":
		f.delete(w, in.KeyID)
	default:
		http.Error(w, `{"__type":"UnknownOperationException"}`, http.StatusBadRequest)
	}
}

func (f *operationKMS) createAlias(w http.ResponseWriter, alias, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys[target] == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	if _, dup := f.aliases[alias]; dup {
		http.Error(w, `{"__type":"AlreadyExistsException"}`, http.StatusBadRequest)
		return
	}
	f.aliases[alias] = target
	writeJSON(w, map[string]any{})
}

func (f *operationKMS) listKeys(w http.ResponseWriter) {
	f.mu.Lock()
	f.listKeysCalls++
	ids := make([]string, 0, len(f.keys))
	for id := range f.keys {
		ids = append(ids, id)
	}
	f.mu.Unlock()
	sort.Strings(ids)
	keys := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		keys = append(keys, map[string]string{"KeyId": id, "KeyArn": "arn:aws:kms:us-east-1:123456789012:key/" + id})
	}
	writeJSON(w, map[string]any{"Keys": keys, "Truncated": false})
}

func (f *operationKMS) listTags(w http.ResponseWriter, id string) {
	f.mu.Lock()
	f.listTagsCalls++
	key := f.keys[id]
	f.mu.Unlock()
	if key == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	tags := make([]map[string]string, 0, len(key.tags))
	for k, v := range key.tags {
		tags = append(tags, map[string]string{"TagKey": k, "TagValue": v})
	}
	writeJSON(w, map[string]any{"Tags": tags, "Truncated": false})
}

func (f *operationKMS) create(w http.ResponseWriter, in struct {
	KeyID    string `json:"KeyId"`
	KeySpec  string `json:"KeySpec"`
	KeyUsage string `json:"KeyUsage"`
	Tags     []struct {
		Key   string `json:"TagKey"`
		Value string `json:"TagValue"`
	} `json:"Tags"`
	AliasName   string `json:"AliasName"`
	TargetKeyID string `json:"TargetKeyId"`
}) {
	alg := algFor(in.KeySpec)
	if alg == "" || in.KeyUsage != "SIGN_VERIFY" || len(in.Tags) == 0 {
		http.Error(w, `{"__type":"ValidationException"}`, http.StatusBadRequest)
		return
	}
	signer, err := crypto.GenerateLockedKey(alg)
	if err != nil {
		http.Error(w, `{"__type":"KMSInternalException"}`, http.StatusInternalServerError)
		return
	}
	f.mu.Lock()
	f.n++
	id := fmt.Sprintf("operation-key-%d", f.n)
	tags := map[string]string{}
	for _, tag := range in.Tags {
		tags[tag.Key] = tag.Value
	}
	f.keys[id] = &operationKMSKey{signer: signer, spec: in.KeySpec, tags: tags, state: "Enabled",
		created: time.Date(2026, 11, 13, 4, 0, f.n, 0, time.UTC)}
	lose := f.loseCreateResponse
	f.loseCreateResponse = false
	f.mu.Unlock()
	if lose {
		loseKMSResponse(w)
		return
	}
	writeJSON(w, map[string]any{"KeyMetadata": map[string]any{"KeyId": id, "KeySpec": in.KeySpec, "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled", "Enabled": true}})
}

func (f *operationKMS) describe(w http.ResponseWriter, id string) {
	f.mu.Lock()
	if target, ok := f.aliases[id]; ok {
		id = target
	}
	key := f.keys[id]
	f.mu.Unlock()
	if key == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	meta := map[string]any{
		"KeyId": id, "KeySpec": key.spec, "KeyUsage": "SIGN_VERIFY", "KeyState": key.state, "Enabled": key.state == "Enabled",
		"CreationDate": float64(key.created.Unix()),
	}
	if !key.deletes.IsZero() {
		meta["DeletionDate"] = float64(key.deletes.Unix())
	}
	writeJSON(w, map[string]any{"KeyMetadata": meta})
}

func (f *operationKMS) publicKey(w http.ResponseWriter, id string) {
	f.mu.Lock()
	key := f.keys[id]
	f.mu.Unlock()
	if key == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]string{"PublicKey": base64.StdEncoding.EncodeToString(key.signer.Public().DER)})
}

func (f *operationKMS) disable(w http.ResponseWriter, id string) {
	f.mu.Lock()
	key := f.keys[id]
	if key != nil {
		key.state = "Disabled"
		f.disableEffects++
	}
	lose := f.loseDisableResponse
	f.loseDisableResponse = false
	f.mu.Unlock()
	if key == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	if lose {
		loseKMSResponse(w)
		return
	}
	writeJSON(w, map[string]any{})
}

func (f *operationKMS) delete(w http.ResponseWriter, id string) {
	f.mu.Lock()
	key := f.keys[id]
	if key != nil {
		key.state = "PendingDeletion"
		key.deletes = key.created.Add(30 * 24 * time.Hour)
		f.deleteEffects++
	}
	lose := f.loseDeleteResponse
	f.loseDeleteResponse = false
	f.mu.Unlock()
	if key == nil {
		http.Error(w, `{"__type":"NotFoundException"}`, http.StatusBadRequest)
		return
	}
	if lose {
		loseKMSResponse(w)
		return
	}
	writeJSON(w, map[string]any{"KeyId": id, "DeletionDate": 0})
}

func (f *operationKMS) lastCreated() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fmt.Sprintf("operation-key-%d", f.n)
}

func (f *operationKMS) createEffects() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

func loseKMSResponse(w http.ResponseWriter) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		panic("AWS KMS emulator response writer cannot model a lost connection")
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		panic(fmt.Sprintf("AWS KMS emulator hijack response: %v", err))
	}
	_ = conn.Close()
}

// A168-L2: a key created for a tenant records that tenant beside the
// operation tag, in the same CreateKey request, so a KMS account several
// tenants share tells their keys apart. Without a tenant nothing is added.
func TestTenantScopedLifecycleTagsTheKeysTenantA168L2(t *testing.T) {
	f := newOperationKMS(t)
	b := awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
		awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()), awskms.WithOpTimeout(0))
	var scoper crypto.KeyTenantScoper = b
	ctx := context.Background()
	const tenant = "11111111-2222-4333-8444-555555555555"
	scoped := scoper.ForKeyTenant(tenant)
	_, ref, err := scoped.GenerateManagedKeyForOperation(ctx, "a168l2-generate", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	_, rotated, err := scoped.RotateKeyForOperation(ctx, "a168l2-rotate", ref)
	if err != nil {
		t.Fatal(err)
	}
	_, unscoped, err := b.GenerateManagedKeyForOperation(ctx, "a168l2-unscoped", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	tagsOf := func(id string) map[string]string {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.keys[id].tags
	}
	for _, id := range []string{ref.ID, rotated.ID} {
		if tags := tagsOf(id); tags["trstctl-tenant"] != tenant || tags["trstctl-managed-key-operation"] == "" {
			t.Fatalf("key %s tags = %v, want the operation tag and trstctl-tenant=%s", id, tags, tenant)
		}
	}
	if tags := tagsOf(unscoped.ID); tags["trstctl-tenant"] != "" {
		t.Fatalf("an unscoped key carries a tenant tag: %v", tags)
	}
	// Revoke acts on the existing key through the scoped lifecycle.
	if err := scoped.RevokeKeyForOperation(ctx, "a168l2-revoke", rotated); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	disabled := f.disableEffects
	f.mu.Unlock()
	if disabled != 1 {
		t.Fatalf("DisableKey effects = %d, want 1", disabled)
	}
}

// A168-L3: the backend reports a key's own dates — when KMS created it, and
// when KMS will delete it once deletion is scheduled.
func TestKeyDatesAreTheProvidersOwnA168L3(t *testing.T) {
	f := newOperationKMS(t)
	b := awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
		awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()), awskms.WithOpTimeout(0))
	var dater crypto.RemoteKeyDater = b
	ctx := context.Background()
	_, ref, err := b.GenerateManagedKeyForOperation(ctx, "a168l3-generate", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	dates, err := dater.KeyDates(ctx, ref)
	created := time.Date(2026, 11, 13, 4, 0, 1, 0, time.UTC)
	if err != nil || !dates.Created.Equal(created) || !dates.DeletionScheduled.IsZero() {
		t.Fatalf("dates of an active key = %+v %v, want created %s and no deletion", dates, err, created)
	}
	if err := b.ZeroizeKeyForOperation(ctx, "a168l3-zeroize", ref); err != nil {
		t.Fatal(err)
	}
	dates, err = dater.KeyDates(ctx, ref)
	if err != nil || !dates.Created.Equal(created) || !dates.DeletionScheduled.Equal(created.Add(30*24*time.Hour)) {
		t.Fatalf("dates of a key pending deletion = %+v %v", dates, err)
	}
	if _, err := dater.KeyDates(ctx, crypto.KeyRef{ID: "missing-key"}); err == nil {
		t.Fatal("a missing key reported dates")
	}
}

func newOperationBackend(f *operationKMS) *awskms.Backend {
	return awskms.New("us-east-1", awskms.Credentials{AccessKeyID: testAK, SecretAccessKey: []byte(testSK)},
		awskms.WithEndpoint(f.srv.URL), awskms.WithHTTPClient(f.srv.Client()), awskms.WithOpTimeout(0))
}

// addUnrelatedKeys models a shared account: keys that belong to no operation.
func (f *operationKMS) addUnrelatedKeys(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := 0; i < n; i++ {
		f.keys[fmt.Sprintf("zz-unrelated-%04d", i)] = &operationKMSKey{spec: "ECC_NIST_P256", tags: map[string]string{"team": "other"}, state: "Enabled"}
	}
}

func (f *operationKMS) calls() (listKeys, listTags int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listKeysCalls, f.listTagsCalls
}

// N0018: once an operation's key carries its alias, a retry resolves it with
// one DescribeKey. It must not walk the account, however many keys it holds.
func TestOperationRetryFindsKeyByAliasWithoutScanningN0018(t *testing.T) {
	f := newOperationKMS(t)
	b := newOperationBackend(f)
	ctx := context.Background()
	_, ref, err := b.GenerateManagedKeyForOperation(ctx, "n0018-op", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	f.addUnrelatedKeys(1000) // far past any scan cap
	keysBefore, tagsBefore := f.calls()
	_, replay, err := b.GenerateManagedKeyForOperation(ctx, "n0018-op", crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("replay in a large account: %v", err)
	}
	keysAfter, tagsAfter := f.calls()
	if replay != ref || f.createEffects() != 1 {
		t.Fatalf("replay ref/effects = %+v/%d, want %+v/1", replay, f.createEffects(), ref)
	}
	if keysAfter != keysBefore {
		t.Fatalf("replay issued %d ListKeys calls, want 0", keysAfter-keysBefore)
	}
	if tagsAfter-tagsBefore > 1 {
		t.Fatalf("replay issued %d ListResourceTags calls, want at most the one ownership check", tagsAfter-tagsBefore)
	}
}

// N0018: a key with no alias (created before aliases, or lost between CreateKey
// and CreateAlias) is found by a scan that exits on the first match and then
// gets its alias, so the next retry is O(1).
func TestOperationFallbackExitsEarlyAndBackfillsAliasN0018(t *testing.T) {
	f := newOperationKMS(t)
	b := newOperationBackend(f)
	ctx := context.Background()
	_, ref, err := b.GenerateManagedKeyForOperation(ctx, "n0018-legacy", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.aliases = map[string]string{} // as if the key predates aliases
	f.mu.Unlock()
	f.addUnrelatedKeys(150)
	_, tagsBefore := f.calls()
	_, got, err := b.GenerateManagedKeyForOperation(ctx, "n0018-legacy", crypto.ECDSAP256)
	if err != nil || got != ref {
		t.Fatalf("fallback lookup = %+v, %v; want %+v", got, err, ref)
	}
	if _, tagsAfter := f.calls(); tagsAfter-tagsBefore > 3 {
		t.Fatalf("fallback examined %d keys, want an early exit on the first match", tagsAfter-tagsBefore)
	}
	keysBefore, _ := f.calls()
	if _, again, err := b.GenerateManagedKeyForOperation(ctx, "n0018-legacy", crypto.ECDSAP256); err != nil || again != ref {
		t.Fatalf("second retry = %+v, %v", again, err)
	}
	if keysAfter, _ := f.calls(); keysAfter != keysBefore {
		t.Fatal("the fallback did not backfill the operation alias")
	}
}

// N0018: with no alias and no match inside the cap, the lookup gives up after
// a bounded number of calls and the operation makes its key; a large account
// neither stalls generation nor blocks it.
func TestOperationFallbackStopsAtCapN0018(t *testing.T) {
	f := newOperationKMS(t)
	b := newOperationBackend(f)
	f.addUnrelatedKeys(1000)
	keysBefore, tagsBefore := f.calls()
	_, ref, err := b.GenerateManagedKeyForOperation(context.Background(), "n0018-capped", crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate in a large account: %v", err)
	}
	keysAfter, tagsAfter := f.calls()
	if keysAfter-keysBefore > 1 || tagsAfter-tagsBefore > 100 {
		t.Fatalf("lookup issued %d ListKeys and %d ListResourceTags calls, want at most 1 and 100", keysAfter-keysBefore, tagsAfter-tagsBefore)
	}
	if got := f.createEffects(); got != 1 {
		t.Fatalf("CreateKey effects = %d, want 1", got)
	}
	_, replay, err := b.GenerateManagedKeyForOperation(context.Background(), "n0018-capped", crypto.ECDSAP256)
	if err != nil || replay != ref || f.createEffects() != 1 {
		t.Fatalf("replay = %+v, %v with %d creates; want the same key and no new one", replay, err, f.createEffects())
	}
}

// An alias is account-wide and anyone with kms:CreateAlias can bind one, so a
// key it names must still carry the operation tag.
func TestOperationAliasToUntaggedKeyIsRefusedN0018(t *testing.T) {
	f := newOperationKMS(t)
	b := newOperationBackend(f)
	ctx := context.Background()
	if _, _, err := b.GenerateManagedKeyForOperation(ctx, "n0018-hijack", crypto.ECDSAP256); err != nil {
		t.Fatal(err)
	}
	f.addUnrelatedKeys(1)
	f.mu.Lock()
	for alias := range f.aliases {
		f.aliases[alias] = "zz-unrelated-0000"
	}
	f.mu.Unlock()
	if _, _, err := b.GenerateManagedKeyForOperation(ctx, "n0018-hijack", crypto.ECDSAP256); err == nil {
		t.Fatal("an alias bound to an untagged key was accepted")
	}
}

// M0016: a key found by the deterministic operation tag is adopted only when
// it carries the requesting tenant's tag.
func TestOperationKeyOfAnotherTenantIsNotAdoptedM0016(t *testing.T) {
	f := newOperationKMS(t)
	b := newOperationBackend(f)
	ctx := context.Background()
	const tenantA = "11111111-2222-4333-8444-555555555555"
	const tenantB = "99999999-2222-4333-8444-555555555555"
	_, ref, err := b.ForKeyTenant(tenantA).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.ForKeyTenant(tenantB).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.ECDSAP256); err == nil {
		t.Fatal("a key tagged for another tenant was adopted via its alias")
	}
	f.mu.Lock()
	f.aliases = map[string]string{}
	f.mu.Unlock()
	if _, _, err := b.ForKeyTenant(tenantB).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.ECDSAP256); err == nil {
		t.Fatal("a key tagged for another tenant was adopted via the tag scan")
	}
	_, replay, err := b.ForKeyTenant(tenantA).GenerateManagedKeyForOperation(ctx, "m0016-op", crypto.ECDSAP256)
	if err != nil || replay != ref {
		t.Fatalf("same-tenant replay = %+v, %v; want %+v", replay, err, ref)
	}
}
