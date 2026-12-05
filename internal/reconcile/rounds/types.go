// SPDX-License-Identifier: BUSL-1.1

package rounds

import (
	"context"
	"time"

	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/reconcile/canon"
	"trstctl.com/trstctl/internal/reconcile/digest"
)

const (
	EventTypeRoundInitiated = "xrec.round.initiated"
	EventTypeRoundAgreement = "xrec.round.agreement"
	EventTypeRoundStaleness = "xrec.round.staleness"
	// EventTypeRoundWitnessFailed records a detected disagreement whose signed
	// witness could not be produced, so the gap is in the ledger and not only in
	// a log line (N0051).
	EventTypeRoundWitnessFailed = "xrec.round.witness_failed"
	// EventTypeRoundPlaneFailed records a plane whose observation or digest
	// failed in a round, so the failure is in the ledger and the other planes
	// still run (N0048).
	EventTypeRoundPlaneFailed = "xrec.round.plane_failed"

	DivergenceClassStaleness = "staleness"

	StalenessReasonStalled   = "watermark_stalled"
	StalenessReasonRegressed = "watermark_regressed"

	SemanticsAgreementAsOfWatermarks = "agreement_as_of_watermarks"
)

// EventAppender is the feature-neutral AN-2 append seam. *events.Log satisfies it
// without this package importing the NATS-backed event log implementation.
type EventAppender interface {
	Append(context.Context, eventspec.Event) (eventspec.Event, error)
}

// DigestSource supplies an already-signed state digest for one authority in a
// round. Rounds never sign; XREC-02 keeps signing inside the isolated signer.
//
// The observation carries the canonical set and Merkle tree ALONGSIDE the
// signed digest (epic C4): when two digests disagree, the round must hand a
// witness builder the sets those digests committed to. Re-observing at witness
// time would race the authorities — the witness would name a subset the
// compared digests never saw.
type DigestSource interface {
	DigestForRound(context.Context, DigestRequest) (PlaneObservation, error)
}

// PlaneObservation is one authority's contribution to a round: the signed
// digest plus the exact canonical set and tree the digest was built from.
type PlaneObservation struct {
	Digest digest.SignedDigest
	Set    canon.Set
	Tree   *digest.Tree
}

type DigestRequest struct {
	RoundID     string
	TenantID    string
	AuthorityID string
}

// Disagreement is a pair of planes in one round whose signed digests committed
// to different canonical state. The scheduler detects it; the sink turns it
// into a signed witness naming exactly the differing subset (XREC-claim-1).
type Disagreement struct {
	RoundID  string
	TenantID string
	Left     PlaneObservation
	Right    PlaneObservation
}

// DisagreementSink receives digest disagreements the round detected. Rounds
// never sign (XREC-02), so witness building and signing live behind this seam;
// the production sink builds, signs and records the witness and hands it to
// quarantine. A nil sink drops disagreements on the floor — which is exactly
// the pre-C4 defect — so the runtime always supplies one.
type DisagreementSink interface {
	RecordDisagreement(context.Context, Disagreement) error
}

// AgreementSink is the optional half of a DisagreementSink that hears about a
// round in which every compared authority agreed, after its agreement event is
// recorded. The production sink releases the quarantines that agreement
// resolves (N0054).
type AgreementSink interface {
	RecordAgreement(context.Context, Agreement) error
}

// Agreement is one round in which every compared authority committed to the
// same state as of its watermark.
type Agreement struct {
	RoundID     string
	TenantID    string
	Authorities []string
	AgreedAt    time.Time
}

type Config struct {
	TenantID string
	Cadence  time.Duration
	Jitter   time.Duration
	Liveness time.Duration
	Planes   []PlaneConfig
}

type PlaneConfig struct {
	AuthorityID string
	Liveness    time.Duration
}

type Watermark struct {
	Position   string    `json:"position"`
	ObservedAt time.Time `json:"observed_at"`
}

type RoundInitiated struct {
	RoundID        string   `json:"round_id"`
	TenantID       string   `json:"tenant_id"`
	PlaneIDs       []string `json:"plane_ids"`
	InitiatedAt    string   `json:"initiated_at"`
	CadenceSeconds int64    `json:"cadence_seconds"`
}

type DigestRef struct {
	AuthorityID       string    `json:"authority_id"`
	DigestHash        string    `json:"digest_hash"`
	WatermarkPosition string    `json:"watermark_position"`
	WatermarkTime     time.Time `json:"watermark_time"`
}

type RoundAgreement struct {
	RoundID    string      `json:"round_id"`
	TenantID   string      `json:"tenant_id"`
	Digests    []DigestRef `json:"digests"`
	Semantics  string      `json:"semantics"`
	RecordedAt string      `json:"recorded_at"`
}

type StalenessDivergence struct {
	RoundID         string    `json:"round_id"`
	TenantID        string    `json:"tenant_id"`
	AuthorityID     string    `json:"authority_id"`
	DivergenceClass string    `json:"divergence_class"`
	Reason          string    `json:"reason"`
	Watermark       Watermark `json:"watermark"`
	Previous        string    `json:"previous_position,omitempty"`
	RecordedAt      string    `json:"recorded_at"`
}

// WitnessFailure is the payload of xrec.round.witness_failed. It names the pair
// and the step that failed and carries no record identifiers or error text,
// which an observed plane could choose.
type WitnessFailure struct {
	RoundID          string `json:"round_id"`
	TenantID         string `json:"tenant_id"`
	LeftAuthorityID  string `json:"left_authority_id"`
	RightAuthorityID string `json:"right_authority_id"`
	Stage            string `json:"stage"`
	RecordedAt       string `json:"recorded_at"`
}

// PlaneFailure is the payload of xrec.round.plane_failed. It names the plane
// and the step that failed and carries no error text, which an observed plane
// could choose.
type PlaneFailure struct {
	RoundID     string `json:"round_id"`
	TenantID    string `json:"tenant_id"`
	AuthorityID string `json:"authority_id"`
	Stage       string `json:"stage"`
	RecordedAt  string `json:"recorded_at"`
}

// Plane failure stages.
const (
	PlaneStageObserve = "observe"
	PlaneStageDigest  = "digest"
)

// Witness failure stages.
const (
	WitnessStageBuild  = "build"
	WitnessStageSign   = "sign"
	WitnessStageRecord = "record"
	WitnessStageAdmit  = "admit"
)

// WitnessStageError lets a DisagreementSink say which step failed.
type WitnessStageError struct {
	Stage string
	Err   error
}

func (e *WitnessStageError) Error() string { return e.Err.Error() }
func (e *WitnessStageError) Unwrap() error { return e.Err }

type Divergence struct {
	AuthorityID string
	Class       string
	Reason      string
	Watermark   Watermark
	Err         error
}

type RoundResult struct {
	RoundID     string
	Agreed      bool
	Digests     []DigestRef
	Divergences []Divergence
}
