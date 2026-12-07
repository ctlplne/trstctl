// SPDX-License-Identifier: BUSL-1.1

package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/depstate"
	"trstctl.com/trstctl/internal/eventspec"
)

type LedgerSegmentV1 struct {
	Version    int               `json:"version"`
	FinalEpoch uint64            `json:"final_epoch,omitempty"`
	Events     []eventspec.Event `json:"events"`
}

type RequiredSetV1 struct {
	Version        int                  `json:"version"`
	TenantID       string               `json:"tenant_id"`
	SubjectRef     string               `json:"subject_ref"`
	LedgerPosition uint64               `json:"ledger_position"`
	Registered     []depstate.Dependent `json:"registered"`
}

// SchemaTenantFrame is the version of required-set and audit-head bodies whose
// positions are per-tenant ordinals (the 1-based index among the tenant's own
// retained events) instead of deployment event-stream positions. Artifacts that
// leave the signer or are stored in tenant-readable events use this frame so a
// tenant never learns a deployment-wide counter from them.
const SchemaTenantFrame = 2

// RequiredSetV2 is RequiredSetV1 in the tenant frame: TenantPosition is the
// ordinal of the last event that advanced the key's dependency state.
type RequiredSetV2 struct {
	Version        int                  `json:"version"`
	TenantID       string               `json:"tenant_id"`
	SubjectRef     string               `json:"subject_ref"`
	TenantPosition uint64               `json:"tenant_position"`
	Registered     []depstate.Dependent `json:"registered"`
}

func EncodeLedgerSegment(finalEpoch uint64, events []eventspec.Event) ([]byte, error) {
	body := LedgerSegmentV1{
		Version:    SchemaV1,
		FinalEpoch: finalEpoch,
		Events:     cloneEvents(events),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode ledger segment: %w", err)
	}
	return raw, nil
}

func DecodeLedgerSegment(raw []byte) (LedgerSegmentV1, error) {
	if len(raw) == 0 {
		return LedgerSegmentV1{}, fmt.Errorf("%w: missing ledger segment", ErrInvalidEvidence)
	}
	var seg LedgerSegmentV1
	if err := json.Unmarshal(raw, &seg); err != nil {
		return LedgerSegmentV1{}, fmt.Errorf("%w: decode ledger segment: %v", ErrInvalidEvidence, err)
	}
	if seg.Version != 0 && seg.Version != SchemaV1 {
		return LedgerSegmentV1{}, fmt.Errorf("%w: unsupported ledger segment version %d", ErrInvalidEvidence, seg.Version)
	}
	seg.Events = cloneEvents(seg.Events)
	return seg, nil
}

func RequiredSetBytes(state depstate.KeyState) ([]byte, error) {
	body := RequiredSetV1{
		Version:        SchemaV1,
		TenantID:       state.TenantID,
		SubjectRef:     state.KeyID,
		LedgerPosition: state.LedgerPosition,
		Registered:     sortedDependents(state.Registered),
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode required set: %w", err)
	}
	return raw, nil
}

func RequiredSetDigest(state depstate.KeyState) ([]byte, error) {
	raw, err := RequiredSetBytes(state)
	if err != nil {
		return nil, err
	}
	return crypto.SHA256Sum(raw), nil
}

// RequiredSetBytesTenant is RequiredSetBytes in the tenant frame.
func RequiredSetBytesTenant(state depstate.KeyState, tenantPosition uint64) ([]byte, error) {
	if tenantPosition == 0 {
		return nil, fmt.Errorf("%w: tenant position is required", ErrInvalidEvidence)
	}
	raw, err := json.Marshal(RequiredSetV2{
		Version: SchemaTenantFrame, TenantID: state.TenantID, SubjectRef: state.KeyID,
		TenantPosition: tenantPosition, Registered: sortedDependents(state.Registered),
	})
	if err != nil {
		return nil, fmt.Errorf("vdec gate: encode required set: %w", err)
	}
	return raw, nil
}

func RequiredSetDigestTenant(state depstate.KeyState, tenantPosition uint64) ([]byte, error) {
	raw, err := RequiredSetBytesTenant(state, tenantPosition)
	if err != nil {
		return nil, err
	}
	return crypto.SHA256Sum(raw), nil
}

func VerifyRequiredSetTenant(raw []byte, state depstate.KeyState, tenantPosition uint64) error {
	var got RequiredSetV2
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("%w: decode required set: %v", ErrInvalidEvidence, err)
	}
	wantRaw, err := RequiredSetBytesTenant(state, tenantPosition)
	if err != nil {
		return err
	}
	got.Registered = sortedDependents(got.Registered)
	got.Version = SchemaTenantFrame
	normalized, err := json.Marshal(got)
	if err != nil {
		return fmt.Errorf("vdec gate: normalize required set: %w", err)
	}
	if !bytes.Equal(normalized, wantRaw) {
		return fmt.Errorf("%w: required set body mismatch", ErrInvalidEvidence)
	}
	return nil
}

func VerifyRequiredSet(raw []byte, state depstate.KeyState) error {
	var got RequiredSetV1
	if err := json.Unmarshal(raw, &got); err != nil {
		return fmt.Errorf("%w: decode required set: %v", ErrInvalidEvidence, err)
	}
	wantRaw, err := RequiredSetBytes(state)
	if err != nil {
		return err
	}
	got.Registered = sortedDependents(got.Registered)
	got.Version = SchemaV1
	normalized, err := json.Marshal(got)
	if err != nil {
		return fmt.Errorf("vdec gate: normalize required set: %w", err)
	}
	if !bytes.Equal(normalized, wantRaw) {
		return fmt.Errorf("%w: required set body mismatch", ErrInvalidEvidence)
	}
	return nil
}

func BoundEvents(events []eventspec.Event, bound uint64) []eventspec.Event {
	out := make([]eventspec.Event, 0, len(events))
	for i, ev := range events {
		pos := ev.Sequence
		if pos == 0 {
			pos = uint64(i + 1)
		}
		if pos > bound {
			continue
		}
		ev.Sequence = pos
		ev.Data = append([]byte(nil), ev.Data...)
		if ev.Actor != nil {
			actor := *ev.Actor
			actor.Roles = append([]string(nil), ev.Actor.Roles...)
			ev.Actor = &actor
		}
		out = append(out, ev)
	}
	return out
}

func AuditChainHead(events []eventspec.Event) []byte {
	head := NewAuditChainHead()
	for _, ev := range events {
		head = ExtendAuditChainHead(head, ev)
	}
	return head
}

// AuditChainHeadTenant commits the same event-by-event chain with each event's
// Sequence replaced by its 1-based ordinal in events, under its own domain. The
// result depends only on this tenant's events, never on deployment positions.
func AuditChainHeadTenant(events []eventspec.Event) []byte {
	head := NewAuditChainHeadTenant()
	for i, ev := range events {
		head = ExtendAuditChainHeadTenant(head, ev, uint64(i)+1)
	}
	return head
}

func NewAuditChainHeadTenant() []byte {
	return crypto.SHA256Sum([]byte("trstctl/vdec/gated-destruction/audit-head/v2"))
}

// ExtendAuditChainHeadTenant extends a tenant-frame head by one event at the
// given ordinal.
func ExtendAuditChainHeadTenant(head []byte, ev eventspec.Event, ordinal uint64) []byte {
	ev.Sequence = ordinal
	return ExtendAuditChainHead(head, ev)
}

// FoldKeyTenantFrame folds one key's dependency state from a tenant's events
// (the first n of them) and reports the ordinal of the last event that advanced
// it. Events keep their own Sequence for the cross-checks inside released
// dependency events; only the returned ordinal is in the tenant frame.
func FoldKeyTenantFrame(tenantID, keyID string, events []eventspec.Event) (depstate.KeyState, uint64, bool, error) {
	folder := depstate.NewKeyFolder(tenantID, keyID)
	for i, ev := range events {
		if err := folder.Apply(ev); err != nil {
			return depstate.KeyState{}, 0, false, fmt.Errorf("%w: fold tenant event %d: %v", ErrInvalidEvidence, i+1, err)
		}
	}
	state, found := folder.Snapshot()
	return state, folder.Ordinal(), found, nil
}

func NewAuditChainHead() []byte {
	return crypto.SHA256Sum([]byte("trstctl/vdec/gated-destruction/audit-head/v1"))
}

// ExtendAuditChainHead uses the same event-by-event commitment as the unary
// gate, allowing large histories to be verified without retaining them.
func ExtendAuditChainHead(head []byte, ev eventspec.Event) []byte {
	entry := struct {
		Previous      []byte           `json:"previous"`
		ID            string           `json:"id,omitempty"`
		Type          string           `json:"type"`
		TenantID      string           `json:"tenant_id"`
		Sequence      uint64           `json:"sequence"`
		SchemaVersion int              `json:"schema_version"`
		DataDigest    []byte           `json:"data_digest"`
		Actor         *eventspec.Actor `json:"actor,omitempty"`
	}{
		Previous:      head,
		ID:            ev.ID,
		Type:          ev.Type,
		TenantID:      ev.TenantID,
		Sequence:      ev.Sequence,
		SchemaVersion: ev.SchemaVersion,
		DataDigest:    crypto.SHA256Sum(ev.Data),
		Actor:         ev.Actor,
	}
	raw, _ := json.Marshal(entry)
	return crypto.SHA256Sum(raw)
}

func cloneEvents(events []eventspec.Event) []eventspec.Event {
	out := make([]eventspec.Event, len(events))
	for i, ev := range events {
		out[i] = ev
		out[i].Data = append([]byte(nil), ev.Data...)
		if ev.Actor != nil {
			actor := *ev.Actor
			actor.Roles = append([]string(nil), ev.Actor.Roles...)
			out[i].Actor = &actor
		}
	}
	return out
}

func sortedDependents(in []depstate.Dependent) []depstate.Dependent {
	out := append([]depstate.Dependent(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Class != out[j].Class {
			return out[i].Class < out[j].Class
		}
		return out[i].ID < out[j].ID
	})
	return out
}
