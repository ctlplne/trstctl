// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

func tenantPositionProto(ledger, tenant uint64) *signerpb.GatedDestroyRequest {
	return &signerpb.GatedDestroyRequest{
		TenantId: "tenant-a", Handle: &signerpb.KeyHandle{Id: "handle-a"}, SubjectRef: "key-a",
		AssertedFinalEpoch: 3, LedgerPosition: ledger, TenantPosition: tenant,
		RequiredSet: []byte(`{"v":2}`), RequiredSetDigest: bytes.Repeat([]byte{1}, 32),
		SatisfactionEvidence: []byte(`{"events":[]}`), AuditChainHead: bytes.Repeat([]byte{2}, 32),
		Context: []byte(`{"command_event_id":"c"}`),
	}
}

func TestGatedDestroyRequestExactlyOnePositionFrame(t *testing.T) {
	if got, err := gatedDestroyRequestFromProto(tenantPositionProto(0, 7)); err != nil || got.TenantPosition != 7 || got.LedgerPosition != 0 {
		t.Fatalf("tenant-frame request: %+v %v", got, err)
	}
	if got, err := gatedDestroyRequestFromProto(tenantPositionProto(9, 0)); err != nil || got.LedgerPosition != 9 || got.TenantPosition != 0 {
		t.Fatalf("legacy request still converts: %+v %v", got, err)
	}
	for name, req := range map[string]*signerpb.GatedDestroyRequest{
		"both": tenantPositionProto(9, 7), "neither": tenantPositionProto(0, 0),
	} {
		if _, err := gatedDestroyRequestFromProto(req); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: err = %v, want InvalidArgument", name, err)
		}
	}
	// Round trip keeps the new field.
	req, err := gatedDestroyRequestFromProto(tenantPositionProto(0, 7))
	if err != nil {
		t.Fatal(err)
	}
	if back := gatedDestroyRequestToProto(req); back.GetTenantPosition() != 7 || back.GetLedgerPosition() != 0 {
		t.Fatalf("round trip lost the position frame: %v", back)
	}
}

// A request in the new format reaching a signer that predates field 14: that
// signer reads only field 5, finds it zero and refuses ("missing ledger
// position"), so the operation never reaches custody. The test pins the wire
// fact that makes this true: a new-format request leaves field 5 zero.
func TestTenantFrameRequestIsRefusedByASignerThatPredatesIt(t *testing.T) {
	wire, err := proto.Marshal(tenantPositionProto(0, 7))
	if err != nil {
		t.Fatal(err)
	}
	var seen signerpb.GatedDestroyRequest
	if err := proto.Unmarshal(wire, &seen); err != nil {
		t.Fatal(err)
	}
	// The predecessor's whole check was GetLedgerPosition() == 0.
	if seen.GetLedgerPosition() != 0 {
		t.Fatal("a tenant-frame request carries field 5, so an older signer would accept it")
	}
}

func TestGatedDestroyIntentTenantFrameIsDomainSeparated(t *testing.T) {
	base := GatedDestroyRequest{
		TenantID: "tenant-a", Handle: "handle-a", SubjectRef: "key-a", AssertedFinalEpoch: 3,
		RequiredSet: []byte(`{}`), RequiredSetDigest: bytes.Repeat([]byte{1}, 32),
		SatisfactionEvidenceDigest: bytes.Repeat([]byte{3}, 32), AuditChainHead: bytes.Repeat([]byte{2}, 32),
		Context: []byte(`{"c":1}`),
	}
	legacy := base
	legacy.LedgerPosition = 777000111
	tenant := base
	tenant.TenantPosition = 4
	li, err := GatedDestroyIntent(legacy)
	if err != nil {
		t.Fatal(err)
	}
	ti, err := GatedDestroyIntent(tenant)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(li.Message), `"domain":"trstctl/gated-destruction-authorization/v1"`) ||
		!strings.Contains(string(li.Message), `"ledger_position":777000111`) {
		t.Fatalf("legacy intent changed: %s", li.Message)
	}
	if !strings.Contains(string(ti.Message), `"domain":"trstctl/gated-destruction-authorization/v2"`) ||
		!strings.Contains(string(ti.Message), `"tenant_position":4`) || strings.Contains(string(ti.Message), "ledger_position") {
		t.Fatalf("tenant-frame intent: %s", ti.Message)
	}
	if bytes.Equal(li.Digest, ti.Digest) {
		t.Fatal("legacy and tenant-frame intents share a digest")
	}
	both := legacy
	both.TenantPosition = 4
	if _, err := GatedDestroyIntent(both); err == nil {
		t.Fatal("intent accepted two position frames")
	}
	none := base
	if _, err := GatedDestroyIntent(none); err == nil {
		t.Fatal("intent accepted no position frame")
	}
}

// The journal request hash of a legacy request is byte-for-byte what it was
// before the field existed, so an in-flight operation found in a signer's
// journal after upgrade still matches its retry.
func TestGatedDestroyJournalHashLegacyUnchangedAndFramesDiffer(t *testing.T) {
	req := GatedDestroyRequest{
		TenantID: "tenant-a", Handle: "handle-a", SubjectRef: "key-a", AssertedFinalEpoch: 3, LedgerPosition: 12,
		RequiredSet: []byte("rs"), RequiredSetDigest: []byte("rsd"), SatisfactionEvidenceDigest: []byte("sed"),
		AuditChainHead: []byte("ach"), Context: []byte("ctx"),
	}
	type predecessor struct {
		TenantID                   string `json:"tenant_id"`
		Handle                     string `json:"handle"`
		SubjectRef                 string `json:"subject_ref"`
		AssertedFinalEpoch         uint64 `json:"asserted_final_epoch"`
		LedgerPosition             uint64 `json:"ledger_position"`
		RequiredSet                []byte `json:"required_set"`
		RequiredSetDigest          []byte `json:"required_set_digest"`
		SatisfiedSet               []byte `json:"satisfied_set,omitempty"`
		SatisfactionEvidence       []byte `json:"satisfaction_evidence"`
		SatisfactionEvidenceDigest []byte `json:"satisfaction_evidence_digest,omitempty"`
		Authorization              []byte `json:"authorization,omitempty"`
		Approvals                  []byte `json:"approvals,omitempty"`
		AuditChainHead             []byte `json:"audit_chain_head"`
		Context                    []byte `json:"context"`
	}
	raw, err := json.Marshal(predecessor{req.TenantID, req.Handle, req.SubjectRef, req.AssertedFinalEpoch, req.LedgerPosition,
		req.RequiredSet, req.RequiredSetDigest, nil, nil, req.SatisfactionEvidenceDigest, nil, nil, req.AuditChainHead, req.Context})
	if err != nil {
		t.Fatal(err)
	}
	got, err := gatedDestroyRequestHash(req)
	if err != nil {
		t.Fatal(err)
	}
	if want := crypto.SHA256Hex(raw); got != want {
		t.Fatalf("legacy journal hash changed: got %s want %s", got, want)
	}
	tenant := req
	tenant.LedgerPosition, tenant.TenantPosition = 0, 12
	other, err := gatedDestroyRequestHash(tenant)
	if err != nil || other == got {
		t.Fatalf("tenant-frame journal hash must differ from the legacy one: %v", err)
	}
}
