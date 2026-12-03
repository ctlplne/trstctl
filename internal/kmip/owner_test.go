// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"context"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// ownerCert returns a client certificate whose subject is CN=<name>. Calling it
// twice with one name gives two certificates (a renewal) with the same subject.
func ownerCert(t *testing.T, name string) []byte {
	t.Helper()
	material, err := mtls.GenerateSignerPeerMaterial(t.TempDir(), name, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	der, err := readCertificateDER(material.Signer.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func ownerTestKEK(t *testing.T) *seal.LocalKEK {
	t.Helper()
	kek, err := seal.GenerateKEK()
	if err != nil {
		t.Fatal(err)
	}
	wrapper, err := seal.NewLocalKEK(kek)
	secret.Wipe(kek)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wrapper.Destroy)
	return wrapper
}

func wireFailed(t *testing.T, s *Server, cert []byte, op Operation, payload []byte) (string, bool) {
	t.Helper()
	resp, err := s.HandleFrame(context.Background(), cert, kmipRequestFrame(op, payload))
	if err != nil {
		t.Fatal(err)
	}
	items, err := DecodeClientResponse(resp)
	if err != nil || len(items) != 1 {
		t.Fatalf("decode response: %v", err)
	}
	return items[0].ResultMessage, items[0].ResultStatus != resultStatusSuccess
}

// C0136: one client of a tenant cannot use another client's objects. Every
// operation answers as it does for an object that does not exist.
func TestKMIPObjectsAreOwnedByTheirClient(t *testing.T) {
	ctx := context.Background()
	rec := &auditsink.Recorder{}
	s := New("tenant-a", VerifiedClientCertAuthenticator{}, rec)
	a, b := ownerCert(t, "client-a.test"), ownerCert(t, "client-b.test")

	aesID, err := s.Create(ctx, a, "AES")
	if err != nil {
		t.Fatal(err)
	}
	wrapID, err := s.Create(ctx, a, "AES")
	if err != nil {
		t.Fatal(err)
	}
	ownKey, err := s.Create(ctx, b, "AES")
	if err != nil {
		t.Fatal(err)
	}
	privID, pubID, err := s.CreateKeyPair(ctx, a, KeyPairSpec{Algorithm: "ECDSA", Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{privID, pubID} {
		if err := s.Activate(ctx, a, id); err != nil {
			t.Fatal(err)
		}
	}
	// A legacy object recorded before owners existed has none.
	s.mu.Lock()
	s.objects["legacy"] = &ManagedObject{ID: "legacy", Algorithm: "AES", State: StateActive, Version: 1, Length: 256,
		Extractable: true, sealedKey: []byte("0123456789abcdef0123456789abcdef")}
	s.mu.Unlock()

	_, unknownGet := s.Get(ctx, b, "kmip-9999")
	_, otherGet := s.Get(ctx, b, aesID)
	if unknownGet == nil || otherGet == nil || strings.ReplaceAll(otherGet.Error(), aesID, "X") != strings.ReplaceAll(unknownGet.Error(), "kmip-9999", "X") {
		t.Fatalf("Get differs: unknown %v, other %v", unknownGet, otherGet)
	}
	same := func(name string, got, unknown error, id string) {
		t.Helper()
		if got == nil || unknown == nil || strings.ReplaceAll(got.Error(), id, "X") != strings.ReplaceAll(unknown.Error(), "kmip-9999", "X") {
			t.Errorf("%s: other client's object answered %v; an unknown object answers %v", name, got, unknown)
		}
	}
	_, e1 := s.Sign(ctx, b, privID, SignatureParams{}, []byte("x"))
	_, e2 := s.Sign(ctx, b, "kmip-9999", SignatureParams{}, []byte("x"))
	same("Sign", e1, e2, privID)
	same("Destroy", s.Destroy(ctx, b, aesID), s.Destroy(ctx, b, "kmip-9999"), aesID)
	same("Revoke", s.Revoke(ctx, b, aesID), s.Revoke(ctx, b, "kmip-9999"), aesID)
	same("RevokeCompromised", s.RevokeCompromised(ctx, b, aesID), s.RevokeCompromised(ctx, b, "kmip-9999"), aesID)
	_, e1 = s.ReKey(ctx, b, aesID)
	_, e2 = s.ReKey(ctx, b, "kmip-9999")
	same("ReKey", e1, e2, aesID)
	same("Activate", s.Activate(ctx, b, privID), s.Activate(ctx, b, "kmip-9999"), privID)
	attr := requestedAttribute{name: "x-note", value: TTLV{Tag: TagAttributeValue, Type: TTLVTextString, Value: []byte("mine")}}
	_, e1 = s.ChangeAttribute(ctx, b, OperationAddAttribute, aesID, attr)
	_, e2 = s.ChangeAttribute(ctx, b, OperationAddAttribute, "kmip-9999", attr)
	same("ChangeAttribute", e1, e2, aesID)
	_, e1 = s.GetAttributes(ctx, b, aesID, nil)
	_, e2 = s.GetAttributes(ctx, b, "kmip-9999", nil)
	same("GetAttributes", e1, e2, aesID)
	_, e1 = s.GetKey(ctx, b, pubID)
	_, e2 = s.GetKey(ctx, b, "kmip-9999")
	same("GetKey", e1, e2, pubID)
	_, e1 = s.SignatureVerify(ctx, b, pubID, SignatureParams{}, []byte("x"), []byte("sig"))
	_, e2 = s.SignatureVerify(ctx, b, "kmip-9999", SignatureParams{}, []byte("x"), []byte("sig"))
	same("SignatureVerify", e1, e2, pubID)

	// Naming A's key as the wrapping key fails like naming an unknown key.
	wrapped := func(cert []byte, target, wrapping string) (string, bool) {
		return wireFailed(t, s, cert, OperationGet, kmipGetWrappedPayload(target, wrapping, encodingOptionNoEncoding))
	}
	if _, failed := wrapped(a, aesID, wrapID); failed {
		t.Fatal("A could not wrap its own key with its own key")
	}
	m1, f1 := wrapped(b, ownKey, wrapID)
	m2, f2 := wrapped(b, ownKey, "kmip-9999")
	if !f1 || !f2 || strings.ReplaceAll(m1, wrapID, "X") != strings.ReplaceAll(m2, "kmip-9999", "X") {
		t.Fatalf("wrapping with A's key = %q (failed %v); with an unknown key = %q (failed %v)", m1, f1, m2, f2)
	}
	// A wire Get of A's private half answers as an unknown object too.
	m1, f1 = wireFailed(t, s, b, OperationGet, kmipUniqueIDPayload(privID))
	m2, f2 = wireFailed(t, s, b, OperationGet, kmipUniqueIDPayload("kmip-9999"))
	if !f1 || !f2 || strings.ReplaceAll(m1, privID, "X") != strings.ReplaceAll(m2, "kmip-9999", "X") {
		t.Fatalf("wire Get of A's private key = %q; unknown = %q", m1, m2)
	}

	// Locate lists a client's own objects and the legacy one, nothing of A's.
	bIDs, err := s.Locate(ctx, b, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(bIDs, ","); strings.Contains(got, aesID) || strings.Contains(got, privID) || !strings.Contains(got, ownKey) || !strings.Contains(got, "legacy") {
		t.Fatalf("B locates %v", bIDs)
	}
	aIDs, _ := s.Locate(ctx, a, "")
	if got := strings.Join(aIDs, ","); strings.Contains(got, ownKey) || !strings.Contains(got, aesID) || !strings.Contains(got, "legacy") {
		t.Fatalf("A locates %v", aIDs)
	}
	// A legacy object is usable by both, and A's objects survived B's attempts.
	for _, cert := range [][]byte{a, b} {
		if key, err := s.Get(ctx, cert, "legacy"); err != nil || len(key) != 32 {
			t.Fatalf("legacy object not usable: %v", err)
		}
	}
	if _, err := s.Get(ctx, a, aesID); err != nil {
		t.Fatalf("A lost its key: %v", err)
	}
	if _, err := s.Sign(ctx, a, privID, SignatureParams{}, []byte("x")); err != nil {
		t.Fatalf("A cannot sign: %v", err)
	}

	// Audit payloads name the acting client.
	ownerA, _ := ownerOf(t, s, aesID)
	for _, r := range rec.Records() {
		if strings.HasPrefix(r.Type, "kmip.object.") && !strings.Contains(string(r.Data), `"client":"subject:`) {
			t.Errorf("%s audit payload does not name the client: %s", r.Type, r.Data)
		}
	}
	if !strings.HasPrefix(ownerA, "subject:") {
		t.Fatalf("owner = %q", ownerA)
	}
}

func ownerOf(t *testing.T, s *Server, id string) (string, bool) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	obj, ok := s.objects[id]
	if !ok {
		return "", false
	}
	return obj.Owner, true
}

// The owner is recorded in the object's state events, so replay restores it,
// a rekey carries it, and a renewed certificate with the same subject keeps
// access.
func TestKMIPOwnerSurvivesReplayRekeyAndRenewal(t *testing.T) {
	ctx := context.Background()
	wrapper := ownerTestKEK(t)
	log := openKMIPValidatedFixture(t, func() seal.KeyWrapper { return wrapper })
	a1, a2, b := ownerCert(t, "client-a.test"), ownerCert(t, "client-a.test"), ownerCert(t, "client-b.test")

	first, err := NewDurable(ctx, "tenant-a", VerifiedClientCertAuthenticator{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	aesID, err := first.Create(ctx, a1, "AES")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.ReKey(ctx, a1, aesID); err != nil {
		t.Fatal(err)
	}
	privID, pubID, err := first.CreateKeyPair(ctx, a1, KeyPairSpec{Algorithm: "ECDSA", Length: 256})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ownerOf(t, first, aesID)
	first.Close()

	second, err := NewDurable(ctx, "tenant-a", VerifiedClientCertAuthenticator{}, &auditsink.Recorder{}, log, wrapper)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	for _, id := range []string{aesID, privID, pubID} {
		if got, _ := ownerOf(t, second, id); got != want || !strings.HasPrefix(got, "subject:") {
			t.Fatalf("replayed owner of %s = %q, want %q", id, got, want)
		}
	}
	if key, err := second.Get(ctx, a2, aesID); err != nil || len(key) != 32 {
		t.Fatalf("renewed certificate (same subject) lost access: %v", err)
	}
	if err := second.Activate(ctx, a2, privID); err != nil {
		t.Fatalf("renewed certificate cannot activate: %v", err)
	}
	if _, err := second.Get(ctx, b, aesID); err == nil {
		t.Fatal("another client read A's key after replay")
	}
	if err := second.Destroy(ctx, b, privID); err == nil {
		t.Fatal("another client destroyed A's key after replay")
	}
	// An owner is also what a registration supplies, ahead of the subject.
	reg := withClientOwner(ctx, "registration:reg-1")
	id, err := second.Create(reg, b, "AES")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := ownerOf(t, second, id); got != "registration:reg-1" {
		t.Fatalf("registration owner = %q", got)
	}
	if _, err := second.Get(withClientOwner(ctx, "registration:reg-1"), a1, id); err != nil {
		t.Fatalf("registration owner lost access when its certificate changed: %v", err)
	}
	if _, err := second.Get(ctx, b, id); err == nil {
		t.Fatal("subject owner read a registration's object")
	}
}

// protocols.kmip.shared_objects keeps the earlier tenant-wide access, and still
// records and audits the owner.
func TestKMIPSharedObjectsRestoresTenantWideAccess(t *testing.T) {
	ctx := context.Background()
	rec := &auditsink.Recorder{}
	s := New("tenant-a", VerifiedClientCertAuthenticator{}, rec)
	s.sharedObjects = true
	a, b := ownerCert(t, "client-a.test"), ownerCert(t, "client-b.test")
	id, err := s.Create(ctx, a, "AES")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, b, id); err != nil {
		t.Fatalf("shared mode refused B: %v", err)
	}
	if ids, _ := s.Locate(ctx, b, "AES"); len(ids) != 1 {
		t.Fatalf("shared Locate = %v", ids)
	}
	if err := s.Revoke(ctx, b, id); err != nil {
		t.Fatalf("shared mode refused B's Revoke: %v", err)
	}
	if owner, _ := ownerOf(t, s, id); !strings.HasPrefix(owner, "subject:") {
		t.Fatalf("owner not recorded in shared mode: %q", owner)
	}
	var created, revoked string
	for _, r := range rec.Records() {
		switch r.Type {
		case "kmip.object.created":
			created = string(r.Data)
		case "kmip.object.revoke":
			revoked = string(r.Data)
		}
	}
	if created == "" || revoked == "" || created == revoked || !strings.Contains(created, `"client":"subject:`) ||
		!strings.Contains(revoked, `"client":"subject:`) || strings.Contains(revoked, ownerPart(created)) {
		t.Fatalf("audit does not tell the creator from the acting client: created=%s revoke=%s", created, revoked)
	}
}

func ownerPart(payload string) string {
	i := strings.Index(payload, `"client":`)
	return payload[i:]
}
