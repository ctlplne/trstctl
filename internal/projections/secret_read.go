// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// EventSecretReadRecorded names who read which stored secret, with what
// outcome, in an hour (B4-04): the first read per reader, secret and outcome in
// the hour, and again each time that hour's count doubles (2, 4, ... 1,048,576),
// per replica. It is an audit record only: the audit log's type and text
// filters answer "who read this secret and when" without storing every read.
const EventSecretReadRecorded = "secret.read_recorded" // #nosec G101 -- event type name; no credential value present (CWE-798)

// Secret read outcomes.
const (
	SecretReadOutcomeRead     = "read"
	SecretReadOutcomeDenied   = "denied"
	SecretReadOutcomeNotFound = "not_found"
)

// SecretReadRecorded is the payload of secret.read_recorded. The value read
// is never part of it.
type SecretReadRecorded struct {
	// CredentialKind is api_token or browser_session; CredentialID is the
	// token id, or the person's tenant-bound subject reference.
	CredentialKind string    `json:"credential_kind"`
	CredentialID   string    `json:"credential_id"`
	Principal      string    `json:"principal"`
	Secret         string    `json:"secret"`
	Outcome        string    `json:"outcome"`
	WindowStart    time.Time `json:"window_start"`
	ReadAt         time.Time `json:"read_at"`
	Count          int       `json:"count"`
	Replica        string    `json:"replica,omitempty"`
}

func init() {
	knownSchemaVersions[EventSecretReadRecorded] = map[int]bool{1: true}
}

// applySecretReadTx validates the record. It has no read model: the event
// log, which the audit log serves, is where it is read.
func (p *Projector) applySecretReadTx(_ context.Context, _ pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventSecretReadRecorded {
		return false, nil
	}
	var pl SecretReadRecorded
	if err := decode(e, &pl); err != nil {
		return true, err
	}
	switch {
	case pl.CredentialID == "" || pl.Secret == "" || pl.ReadAt.IsZero() || pl.WindowStart.IsZero() || pl.Count < 1:
		return true, fmt.Errorf("projections: %s payload is incomplete", e.Type)
	case pl.Outcome != SecretReadOutcomeRead && pl.Outcome != SecretReadOutcomeDenied && pl.Outcome != SecretReadOutcomeNotFound:
		return true, fmt.Errorf("projections: %s outcome %q is unknown", e.Type, pl.Outcome)
	}
	return true, nil
}

// secretReadRecordedPrivacyPolicy: the principal names the reader; the secret
// name is opaque, as in the moved-secret consumer read.
func secretReadRecordedPrivacyPolicy() events.PrivacyEventPolicy {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
	)
	return privacyRules(
		privacyRule("/credential_kind", opaque), privacyRule("/credential_id", opaque),
		privacyRule("/principal", exact), privacyRule("/secret", opaque),
		privacyRule("/outcome", opaque), privacyRule("/window_start", opaque),
		privacyRule("/read_at", opaque), privacyRule("/count", opaque),
		privacyRule("/replica", opaque),
	)
}
