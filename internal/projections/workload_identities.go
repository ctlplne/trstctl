// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// What the Workload API handed out, and what a person decided about it.
const (
	// EventWorkloadIdentityIssued is the audit event that every issuance of the
	// Workload API has. For a certificate it also names the serial, the host and the
	// end, and feeds the record; a token, and an event from before the record, names
	// the kind and the ID only.
	EventWorkloadIdentityIssued   = "spiffe.svid.issued"
	EventWorkloadIdentityRevoked  = "workload.identity.revoked"
	EventWorkloadIdentityReleased = "workload.identity.released"
	EventWorkloadHostSynced       = "workload.host.synced"
)

// WorkloadIdentityIssued is one X.509 identity handed to a workload.
type WorkloadIdentityIssued struct {
	Kind        string    `json:"type"`
	CAID        string    `json:"ca_id"`
	SPIFFEID    string    `json:"spiffe_id"`
	Host        string    `json:"host"`
	EntryDigest string    `json:"entry_digest"`
	Serial      string    `json:"serial"`
	NotAfter    time.Time `json:"not_after"`
}

// WorkloadIdentityRevoked holds an identity and revokes certificates of it.
// Serials names the one certificate that a person revoked; it is empty when the
// whole identity is revoked, which revokes every certificate that is live.
type WorkloadIdentityRevoked struct {
	CAID       string   `json:"ca_id"`
	SPIFFEID   string   `json:"spiffe_id"`
	Serials    []string `json:"serials"`
	ReasonCode int      `json:"reason_code"`
	Reason     string   `json:"reason"`
	RevokedBy  string   `json:"revoked_by"`
}

// WorkloadIdentityReleased lets a held identity get certificates again.
type WorkloadIdentityReleased struct {
	SPIFFEID   string `json:"spiffe_id"`
	Reason     string `json:"reason"`
	ReleasedBy string `json:"released_by"`
}

// WorkloadHostSynced says which set of entries a host agent reported it took.
type WorkloadHostSynced struct {
	Host   string `json:"host"`
	Digest string `json:"digest"`
}

func init() {
	for _, event := range []string{EventWorkloadIdentityIssued, EventWorkloadIdentityRevoked, EventWorkloadIdentityReleased, EventWorkloadHostSynced} {
		knownSchemaVersions[event] = map[int]bool{1: true}
	}
}

func decodeWorkloadEvent[T any](e events.Event) (T, error) {
	var d T
	if err := json.Unmarshal(e.Data, &d); err != nil {
		return d, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	return d, nil
}

func (p *Projector) applyWorkloadIdentityTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventWorkloadIdentityIssued:
		d, err := decodeWorkloadEvent[WorkloadIdentityIssued](e)
		if err != nil || d.Serial == "" {
			return true, err
		}
		return true, p.store.RecordWorkloadIssuedTx(ctx, tx, e.TenantID, d.CAID, d.SPIFFEID, d.Host, d.EntryDigest,
			store.WorkloadSerial{Serial: d.Serial, NotAfter: d.NotAfter}, e.Time, e.Sequence)
	case EventWorkloadIdentityRevoked:
		d, err := decodeWorkloadEvent[WorkloadIdentityRevoked](e)
		if err != nil {
			return true, err
		}
		return true, p.store.RevokeWorkloadIdentityTx(ctx, tx, e.TenantID, d.CAID, d.SPIFFEID, d.Serials, d.ReasonCode,
			d.RevokedBy, d.Reason, e.Time, e.Sequence)
	case EventWorkloadIdentityReleased:
		d, err := decodeWorkloadEvent[WorkloadIdentityReleased](e)
		if err != nil {
			return true, err
		}
		return true, p.store.ReleaseWorkloadIdentityTx(ctx, tx, e.TenantID, d.SPIFFEID, d.ReleasedBy, d.Reason, e.Time, e.Sequence)
	case EventWorkloadHostSynced:
		d, err := decodeWorkloadEvent[WorkloadHostSynced](e)
		if err != nil {
			return true, err
		}
		return true, p.store.RecordWorkloadHostSyncedTx(ctx, tx, e.TenantID, d.Host, d.Digest, e.Time, e.Sequence)
	}
	return false, nil
}

// The issuance event has its rules in the catalog of audit events.
func addWorkloadIdentityPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		exact  = events.PrivacyFieldIdentityExact
		token  = events.PrivacyFieldSubjectToken
		opaque = events.PrivacyFieldOpaqueExact
		text   = events.PrivacyFieldFreeTextClear
	)
	policies[privacyEventPolicyKey{EventWorkloadIdentityRevoked, 1}] = privacyRules(
		privacyRule("/ca_id", opaque), privacyRule("/spiffe_id", token), privacyRule("/serials/*", opaque),
		privacyRule("/reason_code", opaque), privacyRule("/reason", text), privacyRule("/revoked_by", exact))
	policies[privacyEventPolicyKey{EventWorkloadIdentityReleased, 1}] = privacyRules(
		privacyRule("/spiffe_id", token), privacyRule("/reason", text), privacyRule("/released_by", exact))
	policies[privacyEventPolicyKey{EventWorkloadHostSynced, 1}] = privacyRules(
		privacyRule("/host", opaque), privacyRule("/digest", opaque))
}

func addWorkloadIdentityPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventWorkloadIdentityRevoked, 1}] = privacyPayloadShape[WorkloadIdentityRevoked]()
	shapes[privacyEventPolicyKey{EventWorkloadIdentityReleased, 1}] = privacyPayloadShape[WorkloadIdentityReleased]()
	shapes[privacyEventPolicyKey{EventWorkloadHostSynced, 1}] = privacyPayloadShape[WorkloadHostSynced]()
}
