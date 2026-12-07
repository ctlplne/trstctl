// SPDX-License-Identifier: BUSL-1.1

// Package retirement owns the event-sourced CA-key retirement command, its
// durable outbox receiver, and its tenant-scoped serving projection.
package retirement

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/decommission/gate"
	"trstctl.com/trstctl/internal/decommission/record"
	"trstctl.com/trstctl/internal/decommission/retirementwire"
	"trstctl.com/trstctl/internal/eventspec"
)

const (
	SchemaV1 = 1
	// SchemaV2 is the tenant-frame envelope of retirement.requested and
	// retirement.refused: the frozen position is the tenant's own event ordinal
	// (tenant_position), never a deployment stream position (C0543, M0067).
	// Version 1 events keep their deployment position and replay unchanged.
	SchemaV2 = 2

	TypeRetirementRequested      = "decommission.retirement.requested"
	TypeRetirementRetryRequested = "decommission.retirement.retry_requested"
	TypeRetirementRefused        = "decommission.retirement.refused"
	TypeDestructionRecorded      = "decommission.destruction_record.recorded"

	DestinationRetirement = "vdec.retirement.destroy"

	StatusPending   = "pending"
	StatusRefused   = "refused"
	StatusDestroyed = "destroyed"

	defaultKeyClass = "ca-signing-key"
	sha256DigestLen = 32
)

var (
	ErrInvalidCommand      = errors.New("vdec retirement: invalid command")
	ErrCommandConflict     = errors.New("vdec retirement: another command is active")
	ErrSignerUnavailable   = errors.New("vdec retirement: isolated signer is unavailable")
	ErrProjectionMissing   = errors.New("vdec retirement: command projection is missing")
	ErrDestructionRefused  = errors.New("vdec retirement: destruction refused")
	ErrRecordNotVerifiable = errors.New("vdec retirement: signed record is not verifiable")
	ErrRetryUnavailable    = errors.New("vdec retirement: exact failed command is not eligible for a bounded retry")
)

// RequestedV1 is the immutable public command. It binds the exact retained
// event prefix the signer must verify; no private material crosses the boundary.
type RequestedV1 struct {
	TenantID                   string   `json:"tenant_id"`
	KeyID                      string   `json:"key_id"`
	SignerHandle               string   `json:"signer_handle"`
	FinalEpoch                 uint64   `json:"final_epoch"`
	LedgerPosition             uint64   `json:"ledger_position,omitempty"`
	RequiredSet                []byte   `json:"required_set"`
	RequiredSetDigest          []byte   `json:"required_set_digest"`
	AuditChainHead             []byte   `json:"audit_chain_head"`
	CompletionEventsDigest     []byte   `json:"completion_events_digest"`
	RevocationCompletionDigest []byte   `json:"revocation_completion_digest,omitempty"`
	KeyClass                   string   `json:"key_class"`
	Approvals                  []string `json:"approvals,omitempty"`
	// ApprovalSignatures are the operators' signed approvals the signer's
	// quorum policy verifies (N0029). Public material; empty on commands
	// recorded by earlier releases.
	ApprovalSignatures []gate.QuorumApprovalSignatureV1 `json:"approval_signatures,omitempty"`
	// TenantPosition is the per-tenant ordinal of the frozen event prefix (the
	// number of the tenant's own events it covers). Exactly one of LedgerPosition
	// (schema 1) and TenantPosition (schema 2) is set.
	TenantPosition uint64 `json:"tenant_position,omitempty"`
}

// RetryRequestedV1 grants one extra receiver attempt to the original immutable
// destruction command. Its attempt count and payload digest are a first-writer
// fence: replaying this event cannot create a second command or refund a used
// attempt after a crash.
type RetryRequestedV1 struct {
	TenantID       string    `json:"tenant_id"`
	KeyID          string    `json:"key_id"`
	CommandEventID string    `json:"command_event_id"`
	OutboxID       int64     `json:"outbox_id"`
	PayloadSHA256  string    `json:"payload_sha256"`
	Attempts       int       `json:"attempts"`
	RequestKey     string    `json:"request_key"`
	Reason         string    `json:"reason"`
	Actor          string    `json:"actor"`
	RequestedAt    time.Time `json:"requested_at"`
}

// RefusedV1 carries the signer's public signed refusal and local append receipt.
// A later command may retry only after a newer ledger snapshot exists.
type RefusedV1 struct {
	TenantID       string `json:"tenant_id"`
	KeyID          string `json:"key_id"`
	CommandEventID string `json:"command_event_id"`
	FinalEpoch     uint64 `json:"final_epoch"`
	LedgerPosition uint64 `json:"ledger_position,omitempty"`
	RefusalRecord  []byte `json:"refusal_record"`
	SignerEvidence []byte `json:"signer_evidence,omitempty"`
	// TenantPosition replaces LedgerPosition in schema 2 (see RequestedV1).
	TenantPosition uint64 `json:"tenant_position,omitempty"`
}

// RecordedV1 wraps the full offline-verifiable record with the command that
// caused it. The nested record remains the byte-stable downloadable artifact.
type RecordedV1 struct {
	TenantID       string              `json:"tenant_id"`
	KeyID          string              `json:"key_id"`
	CommandEventID string              `json:"command_event_id"`
	Record         record.SignedRecord `json:"record"`
}

type FinalizationContextV1 = retirementwire.FinalizationContextV1

// State is the tenant-filtered serving view rebuilt from immutable retirement
// commands and signer outcomes. Retry grants alter only the original delivery.
type State struct {
	TenantID          string
	KeyID             string
	CommandEventID    string
	Status            string
	FinalEpoch        uint64
	LedgerPosition    uint64
	RefusalRecord     []byte
	DestructionRecord []byte
}

func (r RequestedV1) Validate() error {
	if strings.TrimSpace(r.TenantID) == "" || strings.TrimSpace(r.KeyID) == "" ||
		strings.TrimSpace(r.SignerHandle) == "" || r.FinalEpoch == 0 || (r.LedgerPosition == 0) == (r.TenantPosition == 0) ||
		len(r.RequiredSet) == 0 || len(r.RequiredSetDigest) == 0 || len(r.AuditChainHead) == 0 ||
		len(r.CompletionEventsDigest) == 0 || strings.TrimSpace(r.KeyClass) == "" {
		return ErrInvalidCommand
	}
	if len(r.AuditChainHead) != sha256DigestLen || len(r.CompletionEventsDigest) != sha256DigestLen ||
		len(r.RevocationCompletionDigest) != sha256DigestLen {
		return fmt.Errorf("%w: public evidence digests must be SHA-256", ErrInvalidCommand)
	}
	if !bytes.Equal(crypto.SHA256Sum(r.RequiredSet), r.RequiredSetDigest) {
		return fmt.Errorf("%w: required-set digest mismatch", ErrInvalidCommand)
	}
	return nil
}

func (r RetryRequestedV1) Validate() error {
	if strings.TrimSpace(r.TenantID) == "" || strings.TrimSpace(r.KeyID) == "" ||
		strings.TrimSpace(r.CommandEventID) == "" || r.OutboxID <= 0 ||
		r.Attempts < 1 || r.Attempts >= 2147483647 || len(r.PayloadSHA256) != 64 ||
		strings.TrimSpace(r.RequestKey) == "" || len(r.RequestKey) > 256 ||
		strings.TrimSpace(r.Reason) == "" || len(r.Reason) > 1024 ||
		strings.TrimSpace(r.Actor) == "" || r.RequestedAt.IsZero() {
		return ErrInvalidCommand
	}
	if digest, err := hex.DecodeString(r.PayloadSHA256); err != nil || len(digest) != sha256DigestLen {
		return ErrInvalidCommand
	}
	return nil
}

func (r RefusedV1) Validate() error {
	if strings.TrimSpace(r.TenantID) == "" || strings.TrimSpace(r.KeyID) == "" ||
		strings.TrimSpace(r.CommandEventID) == "" || r.FinalEpoch == 0 || (r.LedgerPosition == 0) == (r.TenantPosition == 0) ||
		len(r.RefusalRecord) == 0 {
		return ErrInvalidCommand
	}
	return nil
}

func (r RecordedV1) Validate() error {
	if strings.TrimSpace(r.TenantID) == "" || strings.TrimSpace(r.KeyID) == "" ||
		strings.TrimSpace(r.CommandEventID) == "" || r.Record.Commitment.TenantID != r.TenantID ||
		r.Record.Commitment.StableKeyID != r.KeyID {
		return ErrInvalidCommand
	}
	trust := crypto.PublicKey{Algorithm: r.Record.AttestationAlgorithm, DER: append([]byte(nil), r.Record.AttestationPublicKeyDER...)}
	if err := record.VerifyRecord(r.Record, trust); err != nil {
		return fmt.Errorf("%w: %v", ErrRecordNotVerifiable, err)
	}
	return nil
}

func EncodeRequested(v RequestedV1) (eventspec.Event, error) {
	if err := v.Validate(); err != nil {
		return eventspec.Event{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, err
	}
	return eventspec.Event{Type: TypeRetirementRequested, TenantID: v.TenantID, SchemaVersion: positionSchema(v.TenantPosition), Data: raw}, nil
}

func EncodeRetryRequested(v RetryRequestedV1) (eventspec.Event, error) {
	if err := v.Validate(); err != nil {
		return eventspec.Event{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, err
	}
	return eventspec.Event{Type: TypeRetirementRetryRequested, TenantID: v.TenantID, SchemaVersion: SchemaV1, Data: raw}, nil
}

func EncodeRefused(v RefusedV1) (eventspec.Event, error) {
	if err := v.Validate(); err != nil {
		return eventspec.Event{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, err
	}
	return eventspec.Event{Type: TypeRetirementRefused, TenantID: v.TenantID, SchemaVersion: positionSchema(v.TenantPosition), Data: raw}, nil
}

func EncodeRecorded(v RecordedV1) (eventspec.Event, error) {
	if err := v.Validate(); err != nil {
		return eventspec.Event{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return eventspec.Event{}, err
	}
	return eventspec.Event{Type: TypeDestructionRecorded, TenantID: v.TenantID, SchemaVersion: SchemaV1, Data: raw}, nil
}

// positionSchema is the envelope version of a command whose frozen position is
// in the tenant frame (tenantPosition != 0) or the legacy deployment frame.
func positionSchema(tenantPosition uint64) int {
	if tenantPosition != 0 {
		return SchemaV2
	}
	return SchemaV1
}

// framedSchemaOK ties the envelope version to the position frame in both
// directions: an event cannot pick its own interpretation.
func framedSchemaOK(schema int, ledger, tenant uint64) bool {
	switch schema {
	case SchemaV1:
		return ledger != 0 && tenant == 0
	case SchemaV2:
		return ledger == 0 && tenant != 0
	}
	return false
}

func DecodeRequested(ev eventspec.Event) (RequestedV1, error) {
	var value RequestedV1
	if err := decodeExactVersions(ev, TypeRetirementRequested, &value); err != nil {
		return RequestedV1{}, err
	}
	if !framedSchemaOK(ev.SchemaVersion, value.LedgerPosition, value.TenantPosition) {
		return RequestedV1{}, fmt.Errorf("%w: position frame does not match schema version %d", ErrInvalidCommand, ev.SchemaVersion)
	}
	return value, value.Validate()
}

func DecodeRetryRequested(ev eventspec.Event) (RetryRequestedV1, error) {
	var value RetryRequestedV1
	if err := decodeExact(ev, TypeRetirementRetryRequested, &value); err != nil {
		return RetryRequestedV1{}, err
	}
	return value, value.Validate()
}

func RetryEventID(tenantID, keyID, commandEventID string, attempts int, requestKey, actor string) string {
	raw, _ := json.Marshal([]any{"trstctl/vdec/retirement-retry/v1", tenantID, keyID, commandEventID, attempts, requestKey, actor})
	return "vdec-retirement-retry-" + crypto.SHA256Hex(raw)
}

func DecodeRefused(ev eventspec.Event) (RefusedV1, error) {
	var value RefusedV1
	if err := decodeExactVersions(ev, TypeRetirementRefused, &value); err != nil {
		return RefusedV1{}, err
	}
	if !framedSchemaOK(ev.SchemaVersion, value.LedgerPosition, value.TenantPosition) {
		return RefusedV1{}, fmt.Errorf("%w: position frame does not match schema version %d", ErrInvalidCommand, ev.SchemaVersion)
	}
	return value, value.Validate()
}

func DecodeRecorded(ev eventspec.Event) (RecordedV1, error) {
	var value RecordedV1
	if err := decodeExact(ev, TypeDestructionRecorded, &value); err != nil {
		return RecordedV1{}, err
	}
	return value, value.Validate()
}

func EncodeFinalizationContext(commandEventID string, requested RequestedV1) ([]byte, error) {
	raw, err := retirementwire.Encode(commandEventID, requested.KeyClass,
		requested.CompletionEventsDigest, requested.RevocationCompletionDigest)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidCommand, err)
	}
	return raw, nil
}

func DecodeFinalizationContext(raw []byte) (FinalizationContextV1, error) {
	value, err := retirementwire.Decode(raw)
	if err != nil {
		return FinalizationContextV1{}, fmt.Errorf("%w: %v", ErrInvalidCommand, err)
	}
	return value, nil
}

func KeyClass(value string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return defaultKeyClass
}

func RequiredSetAndDigest(stateBytes []byte) ([]byte, []byte) {
	body := append([]byte(nil), stateBytes...)
	return body, crypto.SHA256Sum(body)
}

func CompletionDigest(events []eventspec.Event, eventTypes ...string) []byte {
	wanted := make(map[string]struct{}, len(eventTypes))
	for _, typ := range eventTypes {
		wanted[typ] = struct{}{}
	}
	selected := make([]eventspec.Event, 0)
	for _, ev := range events {
		if _, ok := wanted[ev.Type]; ok {
			selected = append(selected, ev)
		}
	}
	raw, _ := json.Marshal(selected)
	return crypto.SHA256Sum(raw)
}

// CompletionDigestTenant is CompletionDigest in the tenant frame: each event
// is hashed with its 1-based ordinal among the tenant's events in place of its
// deployment stream position.
func CompletionDigestTenant(events []eventspec.Event, eventTypes ...string) []byte {
	wanted := make(map[string]struct{}, len(eventTypes))
	for _, typ := range eventTypes {
		wanted[typ] = struct{}{}
	}
	selected := make([]eventspec.Event, 0)
	for i, ev := range events {
		if _, ok := wanted[ev.Type]; ok {
			ev.Sequence = uint64(i) + 1
			selected = append(selected, ev)
		}
	}
	raw, _ := json.Marshal(selected)
	return crypto.SHA256Sum(raw)
}

func CommandEventID(v RequestedV1) string {
	body := struct {
		Domain  string      `json:"domain"`
		Command RequestedV1 `json:"command"`
	}{Domain: "trstctl/vdec/retirement-command/v1", Command: v}
	raw, _ := json.Marshal(body)
	return "vdec-retirement-" + crypto.SHA256Hex(raw)
}

func TerminalEventID(commandEventID, terminal string) string {
	return "vdec-retirement-" + crypto.SHA256Hex([]byte(commandEventID+"\x00"+terminal))
}

func EncodeApprovals(keyClass string, approvals []string, signatures ...gate.QuorumApprovalSignatureV1) ([]byte, error) {
	return gate.EncodeQuorumApprovals(KeyClass(keyClass), approvals, signatures...)
}

// decodeExactVersions is decodeExact for the two position-framed event types,
// which exist at schema 1 and 2.
func decodeExactVersions(ev eventspec.Event, want string, dst any) error {
	if ev.SchemaVersion != SchemaV1 && ev.SchemaVersion != SchemaV2 {
		return ErrInvalidCommand
	}
	probe := ev
	probe.SchemaVersion = SchemaV1
	return decodeExact(probe, want, dst)
}

func decodeExact(ev eventspec.Event, want string, dst any) error {
	if ev.Type != want || ev.SchemaVersion != SchemaV1 || strings.TrimSpace(ev.TenantID) == "" {
		return ErrInvalidCommand
	}
	if err := decodeStrictJSON(ev.Data, dst); err != nil {
		return fmt.Errorf("%w: decode %s: %v", ErrInvalidCommand, want, err)
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}
