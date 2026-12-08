// SPDX-License-Identifier: BUSL-1.1

// Package rotationcommand defines the deterministic identity of one scheduled
// secret-rotation due edge. It is a small leaf so the command side, projector,
// and PostgreSQL receiver validate the same tuple without importing each other.
package rotationcommand

import (
	"encoding/binary"
	"math"
	"strconv"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/tenantview"
)

var namespace = uuid.MustParse("fd264f5e-e55a-53bd-9321-3225305af02a")

const (
	// OuterKeyV3Prefix marks aggregate scheduler idempotency keys whose opaque
	// suffix binds the raw caller key to one tenant registration. Keeping the
	// prefix beside the command identity domains lets the API producer and the
	// PostgreSQL startup validator classify the same lifecycle-aware authority.
	OuterKeyV3Prefix = "secret-rotation-schedule-tick:v3:"
	// LegacyBoundEventSchemaVersion carried the exact due edge but did not bind
	// it to a tenant registration. It remains replay-readable only as old history.
	LegacyBoundEventSchemaVersion = 2
	// EventSchemaVersion binds every identity to the canonical tenant.registered
	// event so a reused tenant UUID starts a disjoint command namespace.
	EventSchemaVersion = 3
	// RefEventSchemaVersion is the run identity and event shape that name the
	// tenant registration (and the schedule's configuration event) by the
	// tenant's keyed reference instead of the raw event-stream sequence (C0543,
	// M0067). The stream is shared by every tenant, so a raw sequence counts
	// everyone's activity, and a tenant knows every other input of the run ID
	// hash and reads the run ID, so a hash over the raw sequence can be solved
	// for it. The database identity_version column stays 3 for both shapes: it
	// records that the command is registration-bound, and the database keeps the
	// raw sequence (row-level security keeps it private).
	RefEventSchemaVersion = 4
)

// IsRegistrationBound reports whether an event schema version carries the
// canonical tenant registration (the raw shape or the reference shape).
func IsRegistrationBound(version int) bool {
	return version == EventSchemaVersion || version == RefEventSchemaVersion
}

// IdentityVersionOfEventSchema returns the database identity version a terminal
// event schema version maps to.
func IdentityVersionOfEventSchema(version int) int {
	if version == RefEventSchemaVersion {
		return EventSchemaVersion
	}
	return version
}

// RegistrationRef is the tenant's keyed reference for the stream sequence of its
// registration event. Zero means it cannot be referenced (no key, or a sequence
// out of range); every identity function refuses zero.
func RegistrationRef(tenantID string, registrationSequence uint64) uint64 {
	if registrationSequence == 0 || registrationSequence > math.MaxInt64 {
		return 0
	}
	ref := tenantview.EncodeRef(tenantID, tenantview.StreamPosition, int64(registrationSequence)) // #nosec G115 -- bounded by MaxInt64 above (CWE-190)
	if ref <= 0 {
		return 0
	}
	return uint64(ref)
}

// RunIDRef is RunID for the reference identity: the hash is over the tenant's
// keyed reference of the registration sequence, never the raw sequence. It
// returns "" when the registration cannot be referenced.
func RunIDRef(tenantID string, tenantRegistrationEventSequence uint64, scheduleID string, dueAt time.Time) string {
	ref := RegistrationRef(tenantID, tenantRegistrationEventSequence)
	if ref == 0 {
		return ""
	}
	return uuid.NewSHA1(namespace, framed(
		"trstctl.secret-rotation-schedule.run.v4",
		tenantID, strconv.FormatUint(ref, 10), scheduleID,
		dueAt.UTC().Format(time.RFC3339Nano),
	)).String()
}

// RunIDFor returns the run ID of the identity at version (3 raw, 4 reference).
func RunIDFor(version int, tenantID string, tenantRegistrationEventSequence uint64, scheduleID string, dueAt time.Time) string {
	switch version {
	case EventSchemaVersion:
		return RunID(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt)
	case RefEventSchemaVersion:
		return RunIDRef(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt)
	}
	return ""
}

// MatchesVersion is Matches for the identity at version.
func MatchesVersion(version int, tenantID string, tenantRegistrationEventSequence uint64, scheduleID, runID string, dueAt time.Time, commandKey, terminalEventID string) bool {
	want := RunIDFor(version, tenantID, tenantRegistrationEventSequence, scheduleID, dueAt)
	return want != "" && tenantRegistrationEventSequence > 0 && !dueAt.IsZero() &&
		runID == want && commandKey == CommandKey(runID) && terminalEventID == TerminalEventID(runID)
}

// VersionOf names the registration-bound identity (3 or 4) that all derivable
// identities of one due edge belong to. ok is false when neither matches.
func VersionOf(tenantID string, tenantRegistrationEventSequence uint64, scheduleID, runID string, dueAt time.Time, commandKey, terminalEventID string) (int, bool) {
	for _, version := range []int{RefEventSchemaVersion, EventSchemaVersion} {
		if MatchesVersion(version, tenantID, tenantRegistrationEventSequence, scheduleID, runID, dueAt, commandKey, terminalEventID) {
			return version, true
		}
	}
	return 0, false
}

// RunIDMatchesAny reports whether runID is the run of this due edge under
// either registration-bound identity.
func RunIDMatchesAny(runID, tenantID string, tenantRegistrationEventSequence uint64, scheduleID string, dueAt time.Time) bool {
	if runID == "" {
		return false
	}
	return runID == RunIDRef(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt) ||
		runID == RunID(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt)
}

// RunID binds one command to one exact tenant registration, schedule, and due
// time. Length framing makes the tuple unambiguous even if a future identity
// format admits characters that were separators in an older schema.
func RunID(tenantID string, tenantRegistrationEventSequence uint64, scheduleID string, dueAt time.Time) string {
	return uuid.NewSHA1(namespace, framed(
		"trstctl.secret-rotation-schedule.run.v3",
		tenantID, strconv.FormatUint(tenantRegistrationEventSequence, 10), scheduleID,
		dueAt.UTC().Format(time.RFC3339Nano),
	)).String()
}

// LegacyRunID reconstructs immutable version-2 history. New producers must use
// RunID so a re-registration cannot reuse this tenant-UUID-only namespace.
func LegacyRunID(tenantID, scheduleID string, dueAt time.Time) string {
	return uuid.NewSHA1(namespace, []byte(
		"run\x00"+tenantID+"\x00"+scheduleID+"\x00"+dueAt.UTC().Format(time.RFC3339Nano))).String()
}

// CommandKey is the inner idempotency identity shared with the connector
// application-secret mutation.
func CommandKey(runID string) string {
	return "secret-rotation-schedule-command:" + runID
}

// TerminalEventID is the immutable receipt identity for a run.
func TerminalEventID(runID string) string {
	return uuid.NewSHA1(namespace, []byte("terminal\x00"+runID)).String()
}

// Matches proves that all derivable identities belong to the supplied due edge.
func Matches(tenantID string, tenantRegistrationEventSequence uint64, scheduleID, runID string, dueAt time.Time, commandKey, terminalEventID string) bool {
	return tenantRegistrationEventSequence > 0 && !dueAt.IsZero() &&
		runID == RunID(tenantID, tenantRegistrationEventSequence, scheduleID, dueAt) &&
		commandKey == CommandKey(runID) && terminalEventID == TerminalEventID(runID)
}

// LegacyMatches validates only already-retained version-2 history.
func LegacyMatches(tenantID, scheduleID, runID string, dueAt time.Time, commandKey, terminalEventID string) bool {
	return !dueAt.IsZero() && runID == LegacyRunID(tenantID, scheduleID, dueAt) &&
		commandKey == CommandKey(runID) && terminalEventID == TerminalEventID(runID)
}

func framed(domain string, fields ...string) []byte {
	size := 8 + len(domain)
	for _, field := range fields {
		size += 8 + len(field)
	}
	out := make([]byte, 0, size)
	out = appendLengthPrefixed(out, domain)
	for _, field := range fields {
		out = appendLengthPrefixed(out, field)
	}
	return out
}

func appendLengthPrefixed(dst []byte, value string) []byte {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	dst = append(dst, size[:]...)
	return append(dst, value...)
}
