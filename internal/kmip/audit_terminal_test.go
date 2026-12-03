// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto/seal"
)

func activePair(t *testing.T, s *Server, client []byte) (string, string) {
	t.Helper()
	ctx := context.Background()
	privID, pubID, err := s.CreateKeyPair(ctx, client, KeyPairSpec{Algorithm: "ECDSA", Length: 256, PrivateExtractable: boolPtr(true)})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{privID, pubID} {
		if err := s.Activate(ctx, client, id); err != nil {
			t.Fatal(err)
		}
	}
	return privID, pubID
}

func boolPtr(b bool) *bool { return &b }

// N0198: Compromised is terminal except for destruction. A plain revoke does
// not return a compromised key to Deactivated, so its public half does not
// verify again and the State attribute keeps showing the compromise.
func TestKMIPCompromisedStateIsTerminalExceptDestroy(t *testing.T) {
	ctx := context.Background()
	s := New("tenant-a", VerifiedClientCertAuthenticator{}, &auditsink.Recorder{})
	client := ownerCert(t, "compromise.test")
	privID, pubID := activePair(t, s, client)
	sig, err := s.Sign(ctx, client, privID, SignatureParams{}, []byte("m"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeCompromised(ctx, client, pubID); err != nil {
		t.Fatal(err)
	}
	err = s.Revoke(ctx, client, pubID)
	var werr wireError
	if !errors.As(err, &werr) || werr.reason != resultReasonPermissionDenied {
		t.Fatalf("plain revoke of a compromised object = %v; want Permission Denied", err)
	}
	if _, err := s.SignatureVerify(ctx, client, pubID, SignatureParams{}, []byte("m"), sig); err == nil {
		t.Fatal("a compromised public key verifies after a plain revoke")
	}
	s.mu.Lock()
	state := s.objects[pubID].State
	s.mu.Unlock()
	if state != StateCompromised {
		t.Fatalf("state = %s, want compromised", state)
	}
	if err := s.Destroy(ctx, client, pubID); err != nil {
		t.Fatalf("destroying a compromised object: %v", err)
	}
}

// N0198: a revoked event recorded after a compromise (an earlier build allowed
// it) does not lower the object on replay.
func TestKMIPReplayKeepsCompromisedAgainstALaterRevokedEvent(t *testing.T) {
	obj := &ManagedObject{ID: "kmip-1", State: StateCompromised}
	replayLifecycle(obj, kmipStateRevokedEventType, StateRevoked, time.Now())
	if obj.State != StateCompromised {
		t.Fatalf("replay lowered a compromised object to %s", obj.State)
	}
	active := &ManagedObject{ID: "kmip-2", State: StateActive}
	replayLifecycle(active, kmipStateRevokedEventType, StateRevoked, time.Now())
	if active.State != StateRevoked {
		t.Fatalf("a plain revoke replays to %s", active.State)
	}
}

type failingAuditor struct{}

func (failingAuditor) Audit(context.Context, string, string, []byte) error {
	return errors.New("audit store down")
}

// N0039: key export and signing are audited with the client that did them, a
// refused operation is audited, and a release the audit log cannot record is
// withheld.
func TestKMIPKeyReleaseAndSigningAreAuditedWithTheClient(t *testing.T) {
	ctx := context.Background()
	rec := &auditsink.Recorder{}
	s := New("tenant-a", VerifiedClientCertAuthenticator{}, rec)
	client := ownerCert(t, "audited.test")
	owner := s.callerOwner(ctx, client)

	symID, err := s.Create(ctx, client, "AES")
	if err != nil {
		t.Fatal(err)
	}
	privID, pubID := activePair(t, s, client)
	if key, err := s.Get(ctx, client, symID); err != nil || len(key) != 32 {
		t.Fatalf("get: %v", err)
	}
	if _, err := s.GetKey(ctx, client, privID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, client, privID, SignatureParams{}, []byte("m")); err != nil {
		t.Fatal(err)
	}
	if rec.Count("kmip.object.get") != 2 || rec.Count("kmip.object.signed") != 1 {
		t.Fatalf("audit counts get=%d signed=%d, want 2 and 1", rec.Count("kmip.object.get"), rec.Count("kmip.object.signed"))
	}
	for _, r := range rec.Records() {
		if strings.HasPrefix(r.Type, "kmip.object.") && !strings.Contains(string(r.Data), `"client":"`+owner+`"`) {
			t.Errorf("%s carries no client identity: %s", r.Type, r.Data)
		}
	}
	// A refused sign is audited.
	if err := s.Revoke(ctx, client, privID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Sign(ctx, client, privID, SignatureParams{}, []byte("m")); err == nil {
		t.Fatal("a revoked key signed")
	}
	if rec.Count("kmip.object.denied") != 1 {
		t.Fatalf("denied audit events = %d, want 1", rec.Count("kmip.object.denied"))
	}
	_ = pubID

	// With the audit log down, nothing is released.
	down := New("tenant-a", VerifiedClientCertAuthenticator{}, failingAuditor{})
	id, err := down.Create(ctx, client, "AES")
	if err != nil {
		t.Fatal(err)
	}
	if key, err := down.Get(ctx, client, id); err == nil {
		t.Fatalf("a key was released without an audit record (%d bytes)", len(key))
	}
	priv, _ := activePair(t, down, client)
	if _, err := down.Sign(ctx, client, priv, SignatureParams{}, []byte("m")); err == nil {
		t.Fatal("a signature was released without an audit record")
	}
	if _, err := down.GetKey(ctx, client, priv); err == nil {
		t.Fatal("a private key was exported without an audit record")
	}
}

type failingWrapper struct{ seal.KeyWrapper }

func (failingWrapper) WrapDEK([]byte) ([]byte, error) {
	return nil, errors.New("dial tcp 10.9.8.7:5432: connect: connection refused (user trstctl_app)")
}

// N0201: a failure inside the server answers with a fixed message and a
// reference. The backend's text stays in the server log.
func TestKMIPInternalFailuresDoNotEchoInfrastructureText(t *testing.T) {
	ctx := context.Background()
	log, wrapper := kmipReplicaFixture(t)
	s, err := NewDurable(ctx, "kmip-generic-errors", certAuth{}, &auditsink.Recorder{}, log, failingWrapper{wrapper})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	resp, err := s.HandleFrame(ctx, []byte("good-client"), kmipRequestFrame(OperationCreate, kmipCreateAES256Payload()))
	if err != nil {
		t.Fatal(err)
	}
	if status := responseStatus(t, resp, OperationCreate); status != resultStatusOperationFailed {
		t.Fatalf("status = %d, want failure", status)
	}
	for _, leaked := range []string{"10.9.8.7", "5432", "trstctl_app", "dial tcp", "persist state"} {
		if bytes.Contains(resp, []byte(leaked)) {
			t.Fatalf("the response echoes infrastructure text %q", leaked)
		}
	}
	if !bytes.Contains(resp, []byte("reference ")) {
		t.Fatal("the response carries no reference for the server log")
	}
	// A missing object still answers plainly, as before.
	resp, err = s.HandleFrame(ctx, []byte("good-client"), kmipRequestFrame(OperationGet, kmipUniqueIDPayload("kmip-nope")))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("not available")) {
		t.Fatal("an unknown object no longer answers not available")
	}
}
