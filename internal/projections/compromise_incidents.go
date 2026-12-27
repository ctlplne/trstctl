// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// An incident that a person opens, and a person closes. Revocations for compromise open one
// by themselves: no event of their own is needed, because the revocation says it.
const (
	EventIncidentDeclared          = "incident.declared"
	EventIncidentDeclarationClosed = "incident.declaration.closed"
	// EventIncidentTrackingStarted marks from where on the revocations of a tenant open
	// incidents. It is recorded once, so that a rebuild opens none for older ones either.
	EventIncidentTrackingStarted = "incident.tracking.started"
)

// IncidentDeclared is the payload of incident.declared.
type IncidentDeclared struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Reason string `json:"reason,omitempty"`
}

// IncidentDeclarationClosed is the payload of incident.declaration.closed.
type IncidentDeclarationClosed struct {
	ID       string           `json:"id"`
	Note     string           `json:"note"`
	LeftOpen []store.LeftOpen `json:"left_open"`
}

func init() {
	knownSchemaVersions[EventIncidentDeclared] = map[int]bool{1: true}
	knownSchemaVersions[EventIncidentDeclarationClosed] = map[int]bool{1: true}
	knownSchemaVersions[EventIncidentTrackingStarted] = map[int]bool{1: true}
}

// CompromiseReason reads a reason as a declaration of compromise, or returns "". Certificate
// revocations use the RFC 5280 names; agent certificates, SSH certificates and signing keys
// take a typed reason, so spacing and case do not matter there.
func CompromiseReason(reason string) string {
	plain := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, reason)
	for _, known := range []string{string(crypto.RevocationReasonKeyCompromise), "cACompromise", "aACompromise"} {
		if plain == strings.ToLower(known) {
			return known
		}
	}
	return ""
}

// CompromisedByEvent reads what an event declares compromised: the reason and the credentials.
// ok is false for an event that declares no compromise.
func CompromisedByEvent(e events.Event) (string, []store.CoveredCredential, bool) {
	switch e.Type {
	case EventCertificateRevoked, EventCertificateRevocationBatchApplied, EventCAAuthorityRevoked,
		EventAgentCertRevoked, EventSSHCertificateRevoked, EventCodeSigningKeyDisabled:
	default:
		return "", nil, false
	}
	var p struct {
		ID          string `json:"id"`
		Agent       string `json:"agent"`
		Fingerprint string `json:"fingerprint"`
		// Text for a certificate and a number up to 2^64 for SSH.
		Serial json.RawMessage `json:"serial"`
		KeyID  string          `json:"key_id"`
		Reason string          `json:"reason"`
		Items  []struct {
			Fingerprint string `json:"fingerprint"`
			Status      string `json:"status"`
		} `json:"items"`
	}
	if json.Unmarshal(e.Data, &p) != nil {
		return "", nil, false
	}
	reason := CompromiseReason(p.Reason)
	if reason == "" {
		return "", nil, false
	}
	serial := strings.Trim(string(p.Serial), `"`)
	if serial == "0" || serial == "null" {
		serial = ""
	}
	var out []store.CoveredCredential
	add := func(kind, ref, agent string) {
		if ref != "" {
			out = append(out, store.CoveredCredential{Kind: kind, Ref: ref, AgentID: agent})
		}
	}
	switch e.Type {
	case EventCertificateRevoked:
		add(store.CoveredCertificate, p.Fingerprint, "")
	case EventCertificateRevocationBatchApplied:
		for _, item := range p.Items {
			if item.Status == "revoked" || item.Status == "queued" {
				add(store.CoveredCertificate, item.Fingerprint, "")
			}
		}
	case EventCAAuthorityRevoked:
		add(store.CoveredAuthority, p.ID, "")
	case EventAgentCertRevoked:
		add(store.CoveredAgentCertificate, cmp.Or(serial, p.Fingerprint), p.ID)
	case EventSSHCertificateRevoked:
		// A key ID often is the person's name. The revocation says which one it was.
		if serial == "" && p.KeyID != "" {
			serial = "by key ID, " + e.ID
		}
		add(store.CoveredSSHCertificate, serial, "")
	case EventCodeSigningKeyDisabled:
		add(store.CoveredSigningKey, p.KeyID, "")
	}
	return reason, out, len(out) > 0
}

func (p *Projector) applyCompromiseIncidentTx(ctx context.Context, tx pgx.Tx, e events.Event) error {
	reason, covers, ok := CompromisedByEvent(e)
	if !ok {
		return nil
	}
	return p.store.ApplyCompromiseRevocationTx(ctx, tx, e.TenantID, store.CompromiseIncident{ID: e.ID, Source: "revocation",
		Reason: reason, DeclaredAt: e.Time, DeclaredBy: actorSubject(e), Covers: covers}, e.Sequence)
}

func actorSubject(e events.Event) string {
	if e.Actor == nil {
		return ""
	}
	return e.Actor.Subject
}

func (p *Projector) applyIncidentDeclarationTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventIncidentTrackingStarted:
		return true, p.store.StartIncidentTrackingTx(ctx, tx, e.TenantID, e.Sequence)
	case EventIncidentDeclared:
		var d IncidentDeclared
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if d.ID == "" || d.Title == "" {
			return true, errors.New("projections: a declared incident needs an ID and a title")
		}
		return true, p.store.ApplyIncidentDeclaredTx(ctx, tx, e.TenantID, store.CompromiseIncident{ID: d.ID, Source: "manual",
			Reason: d.Reason, Title: d.Title, DeclaredAt: e.Time, DeclaredBy: actorSubject(e)}, e.Sequence)
	case EventIncidentDeclarationClosed:
		var c IncidentDeclarationClosed
		if err := json.Unmarshal(e.Data, &c); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if c.ID == "" || c.Note == "" {
			return true, errors.New("projections: closing an incident needs the incident and a note")
		}
		return true, p.store.ApplyIncidentDeclarationClosedTx(ctx, tx, e.TenantID, c.ID, actorSubject(e), c.Note, c.LeftOpen, e.Time)
	}
	return false, nil
}

// IncidentTrackingStarted is the payload of incident.tracking.started: the event says it all.
type IncidentTrackingStarted struct{}

func addIncidentDeclarationPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	policies[privacyEventPolicyKey{EventIncidentTrackingStarted, 1}] = privacyRules()
	policies[privacyEventPolicyKey{EventIncidentDeclared, 1}] = privacyRules(
		privacyRule("/id", events.PrivacyFieldOpaqueExact), privacyRule("/title", events.PrivacyFieldFreeTextClear),
		privacyRule("/reason", events.PrivacyFieldOpaqueExact))
	policies[privacyEventPolicyKey{EventIncidentDeclarationClosed, 1}] = privacyRules(
		privacyRule("/id", events.PrivacyFieldOpaqueExact), privacyRule("/note", events.PrivacyFieldFreeTextClear),
		privacyRule("/left_open/*/task", events.PrivacyFieldOpaqueExact), privacyRule("/left_open/*/count", events.PrivacyFieldOpaqueExact))
}

func addIncidentDeclarationPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventIncidentTrackingStarted, 1}] = privacyPayloadShape[IncidentTrackingStarted]()
	shapes[privacyEventPolicyKey{EventIncidentDeclared, 1}] = privacyPayloadShape[IncidentDeclared]()
	shapes[privacyEventPolicyKey{EventIncidentDeclarationClosed, 1}] = privacyPayloadShape[IncidentDeclarationClosed]()
}
