// SPDX-License-Identifier: BUSL-1.1

// Package eventspec holds the pure, dependency-light type surface of the AN-2
// event log: the Event envelope, its Actor, and the default schema version. It
// imports only the standard library — no NATS, no SQL — so packages that need only
// to construct or read Event values (for example internal/succession's projection layer)
// can depend on it WITHOUT linking the embedded message bus. internal/events
// aliases these types so every existing events.Event / events.Actor reference keeps
// working, while the sacred signer's dependency closure (AN-4) stays free of
// github.com/nats-io. See internal/events for the JetStream-backed Log.
package eventspec

import (
	"errors"
	"fmt"
	"time"
)

// DefaultSchemaVersion is the schema version stamped on every appended event whose
// producer does not set one explicitly, and the version assumed for a legacy stored
// event that predates the field (SCHEMA-001). It is the baseline (v1) payload shape
// for each event type; bump the producer's SchemaVersion when an existing type's
// payload shape changes so a version-aware projector can tell old events from new
// ones on replay rather than silently mis-projecting them.
const DefaultSchemaVersion = 1

// ErrUnknownSchemaVersion marks an event of a type this binary decodes, stored
// at a schema version it does not know (SCHEMA-001). A decoder of a family
// whose events change authority or evidence state returns it instead of
// skipping the event: a newer replica may have written a shape that changes
// what an older one would decide (a revocation, a re-wrap), and an older
// replica that read past it would fail open. Match it with errors.Is.
var ErrUnknownSchemaVersion = errors.New("eventspec: unknown event schema version")

// UnknownSchemaVersionError names the family, event type and version a
// decoder refused, and the newest version it knows. It satisfies
// errors.Is(err, ErrUnknownSchemaVersion).
type UnknownSchemaVersionError struct {
	Family  string
	Type    string
	Version int
	Known   int
}

// Error implements error.
func (e *UnknownSchemaVersionError) Error() string {
	return fmt.Sprintf("%s: event type %q schema version %d is newer than the newest this build decodes (%d)",
		e.Family, e.Type, e.Version, e.Known)
}

// Unwrap lets errors.Is match ErrUnknownSchemaVersion.
func (e *UnknownSchemaVersionError) Unwrap() error { return ErrUnknownSchemaVersion }

// Event is the immutable envelope appended to the AN-2 event log. The event log is
// the source of truth; both the relational read state and the audit trail are
// projections of these events.
type Event struct {
	ID       string    // unique event id (assigned on Append if empty)
	Type     string    // event type, e.g. "tenant.registered"
	TenantID string    // AN-1: every event carries its tenant
	Time     time.Time // emit time (assigned on Append if zero)
	Data     []byte    // opaque domain payload
	Sequence uint64    // stream sequence; assigned on Append and set on Replay
	Actor    *Actor    // who performed the mutation (R2.1); nil for system/background events

	// SchemaVersion is the payload-shape version of this event's Type (SCHEMA-001,
	// AN-2). It is assigned DefaultSchemaVersion on Append when left zero, and is
	// reconstructed on Replay (a legacy event with no stored version reads back as
	// DefaultSchemaVersion). A projector dispatches on (Type, SchemaVersion) so a
	// payload-shape change to an existing type cannot silently mis-project on a
	// rebuild — the new shape carries a new version and old events keep theirs.
	SchemaVersion int

	// Protection retains the immutable storage envelope beside a readable view.
	// SensitiveErased is set only by an opener with verified key-destruction
	// evidence. Producers must never set either field on an ordinary append.
	Protection      *ProtectedPayload `json:"protection,omitempty"`
	SensitiveErased bool              `json:"sensitive_erased,omitempty"`
}

// LocalTokenCreateActor is the one system actor that mints API tokens: the
// custody-bound `trstctl token create` host command. It is a fixed name, not a
// prefix, so a tenant subject that merely starts with "trstctl:" is never taken
// for it (C0448).
// #nosec G101 -- an actor name, not a credential (CWE-798)
const LocalTokenCreateActor = "trstctl:local-token-create"

// LocalRecoveryActor is the system actor of the host-side local sign-in
// recovery (`trstctl admin local-signin reset`): the audit evidence that a
// person with custody of the host issued a passphrase reset link.
const LocalRecoveryActor = "trstctl:local-recovery"

// LocalQuarantineResolveActor is the one actor that may resolve a projection
// quarantine: the host command `trstctl --resolve-projection-quarantine`. Like
// LocalTokenCreateActor it is a fixed name, never a prefix (C0117).
const LocalQuarantineResolveActor = "trstctl:local-quarantine-resolve"

// Actor identifies the authenticated caller responsible for an event — the "who" of
// the who-did-what-when-under-what-authorization audit trail (R2.1, F9). It is
// recorded on every event appended under a request context that carries it;
// background or system appends leave it nil (honestly unattributed rather than
// fabricated).
type Actor struct {
	Subject string   `json:"subject"`         // authenticated subject (token subject or OIDC sub)
	Roles   []string `json:"roles,omitempty"` // role names the subject acted under (the "authorization")
}

// ProtectedPayload is a storage envelope, never a readable event body. It keeps
// only public routing metadata and authenticated ciphertext. The crypto codec
// lives outside this dependency-light package; signer-side users still import
// no event bus, database or crypto implementation through this type surface.
type ProtectedPayload struct {
	Version      int    `json:"version"`
	KeyID        string `json:"key_id"`
	PolicyDigest string `json:"policy_digest"`
	Ciphertext   []byte `json:"ciphertext"`
}
