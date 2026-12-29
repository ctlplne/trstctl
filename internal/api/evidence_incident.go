// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The parts of the incident response report that name what happened: the incidents with what
// they cover, the sites by name, and every decision of a person with who made it and when.

// Acts a person decides in an incident.
const (
	actDeclared          = "declared"
	actClosed            = "closed"
	actCeremonyOpened    = "asked_to_revoke_ca"
	actCeremonyApproved  = "approved_revoking_ca"
	actCeremonyCancelled = "cancelled_revoking_ca"
	actStartApproved     = "approved_start"
	actStarted           = "started_move"
	actStopped           = "stopped"
	actWentOn            = "went_on"
	actTookBack          = "took_back"
	actTookAllBack       = "took_back_all"
	actRevokedReplaced   = "revoked_replaced"
	actRemovedTrust      = "removed_trust"
	actEnded             = "ended"
	actRevokedCerts      = "revoked_certificates"
	actRevokedCA         = "revoked_ca"
	actSecretMoved       = "moved_secret"
	actEmergencyOpened   = "opened_emergency_access"
	actEmergencyReviewed = "reviewed_emergency_access"
	actEmergencyIssued   = "recorded_emergency_certificate"
	actEmergencyAsked    = "asked_for_emergency_certificate"
	actEmergencyApproved = "approved_emergency_certificate"
	actEmergencyToRevoke = "asked_to_revoke_emergency_certificate"
	actRevokedSSH        = "revoked_ssh_certificate"
	actDisabledSigning   = "disabled_signing_key"
	actRevokedAgent      = "revoked_agent_certificate"
)

// listedEvents are the events that are one decision by themselves: the act and its section.
var listedEvents = map[string][2]string{
	projections.EventIncidentDeclared:                     {actDeclared, "incidents"},
	projections.EventIncidentDeclarationClosed:            {actClosed, "incidents"},
	"issuer.move.started":                                 {actStarted, "moves away from an authority"},
	"discovery.finding.secret_moved":                      {actSecretMoved, "leaked secrets"},
	"pam.emergency.opened":                                {actEmergencyOpened, "emergency access"},
	"pam.emergency.reviewed":                              {actEmergencyReviewed, "emergency access"},
	"breakglass.issued":                                   {actEmergencyIssued, "emergency access"},
	projections.EventBreakglassOfflineRevocationRequested: {actEmergencyToRevoke, "emergency access"},
	projections.EventSSHCertificateRevoked:                {actRevokedSSH, "SSH, signing and agent keys"},
	projections.EventCodeSigningKeyDisabled:               {actDisabledSigning, "SSH, signing and agent keys"},
	projections.EventAgentCertRevoked:                     {actRevokedAgent, "SSH, signing and agent keys"},
}

const (
	sectionMoves        = "moves away from an authority"
	sectionCARevocation = "CA revocation"
	sectionRevocations  = "revoked certificates"
	revokeCAPurposeMark = "revoke-ca:"
)

// decisionLog collects the decisions of one replay. A replacement run records its whole
// state each time, so a decision about it is read from what changed.
type decisionLog struct {
	items      []IncidentDecision
	runs       map[string]migration.Run
	ceremonies map[string]bool
	approvals  map[string][]IncidentDecision
}

func newDecisionLog() *decisionLog {
	return &decisionLog{runs: map[string]migration.Run{}, ceremonies: map[string]bool{}, approvals: map[string][]IncidentDecision{}}
}

// personOf is the person who caused an event, or "" for the work that trstctl or an agent
// does by itself.
func personOf(e events.Event) string {
	if e.Actor == nil || strings.HasPrefix(e.Actor.Subject, "agent:") || strings.HasPrefix(e.Actor.Subject, "system:") {
		return ""
	}
	return e.Actor.Subject
}

func (l *decisionLog) add(e events.Event, inWindow bool, section, act, subject string, refs ...string) {
	if inWindow && len(l.items) < evidenceDecisionLimit {
		l.items = append(l.items, IncidentDecision{At: e.Time.UTC(), Section: section, Event: e.Type, EventID: e.ID,
			Action: act, Subject: subject, DecidedBy: personOf(e), refs: refs})
	}
}

// observe reads one event of the history up to the end of the window.
func (l *decisionLog) observe(e events.Event, inWindow bool) {
	var p struct {
		ID          string   `json:"id"`
		CeremonyID  string   `json:"ceremony_id"`
		Purpose     string   `json:"purpose"`
		Fingerprint string   `json:"fingerprint"`
		Reason      string   `json:"reason"`
		RequestID   string   `json:"request_id"`
		Decision    string   `json:"decision"`
		Requester   string   `json:"requester"`
		Approvers   []string `json:"approvers"`
		Items       []struct {
			Matched bool `json:"matched"`
		} `json:"items"`
	}
	switch e.Type {
	case projections.EventMigrationLedRunStarted, projections.EventMigrationLedRunAdvanced:
		l.observeRun(e, inWindow)
		return
	}
	if json.Unmarshal(e.Data, &p) != nil {
		return
	}
	if act, listed := listedEvents[e.Type]; listed {
		l.add(e, inWindow, act[1], act[0], "")
		return
	}
	switch e.Type {
	case projections.EventApprovalDecisionRecorded:
		if p.Decision == "approve" && personOf(e) != "" {
			l.approvals[p.RequestID] = append(l.approvals[p.RequestID], IncidentDecision{At: e.Time.UTC(), Section: sectionMoves,
				Event: e.Type, EventID: e.ID, Action: actStartApproved, DecidedBy: personOf(e)})
		}
	case projections.EventCACeremonyStarted:
		if strings.HasPrefix(p.Purpose, revokeCAPurposeMark) {
			l.ceremonies[p.CeremonyID] = true
			l.add(e, inWindow, sectionCARevocation, actCeremonyOpened, "")
		}
	case projections.EventCACeremonyApproved:
		if l.ceremonies[p.CeremonyID] {
			l.add(e, inWindow, sectionCARevocation, actCeremonyApproved, "")
		}
	case projections.EventCACeremonyCancelled:
		if l.ceremonies[p.CeremonyID] {
			l.add(e, inWindow, sectionCARevocation, actCeremonyCancelled, "")
		}
	case projections.EventCAAuthorityRevoked:
		l.add(e, inWindow, sectionCARevocation, actRevokedCA, "", "authority:"+p.ID)
	case projections.EventCertificateRevoked, projections.EventCertificateRevocationBatchApplied:
		if projections.CompromiseReason(p.Reason) == "" || personOf(e) == "" {
			return
		}
		matched := 0
		for _, item := range p.Items {
			if item.Matched {
				matched++
			}
		}
		if len(p.Items) > 0 {
			l.add(e, inWindow, sectionRevocations, actRevokedCerts, fmt.Sprintf("%d certificates", matched))
			return
		}
		l.add(e, inWindow, sectionRevocations, actRevokedCerts, "", "certificate:"+p.Fingerprint)
	case projections.EventBreakglassOfflineRecorded:
		if !inWindow {
			return
		}
		var issued projections.BreakglassOfflineRecorded
		if json.Unmarshal(e.Data, &issued) != nil {
			return
		}
		record := func(act, who string) {
			if who != "" && len(l.items) < evidenceDecisionLimit {
				l.items = append(l.items, IncidentDecision{At: issued.IssuedAt.UTC(), Section: "emergency access", Event: e.Type,
					EventID: e.ID, Action: act, Subject: issued.Subject, DecidedBy: who})
			}
		}
		record(actEmergencyAsked, issued.Requester)
		for _, approver := range issued.Approvals {
			record(actEmergencyApproved, approver)
		}
	}
}

// observeRun reads what a person did to a replacement run.
func (l *decisionLog) observeRun(e events.Event, inWindow bool) {
	var recorded projections.MigrationRunRecorded
	if json.Unmarshal(e.Data, &recorded) != nil || recorded.Run.Incident == nil {
		return
	}
	run := recorded.Run
	before, seen := l.runs[run.ID]
	l.runs[run.ID] = run
	if !seen {
		if run.Approval != nil && inWindow {
			l.items = append(l.items, l.approvals[run.Approval.RequestID]...)
		}
		l.add(e, inWindow, sectionMoves, actStarted, "", "authority:"+run.Incident.CompromisedIssuerID)
		return
	}
	if personOf(e) == "" {
		return
	}
	switch {
	case run.EndReason != "" && before.EndReason == "":
		l.add(e, inWindow, sectionMoves, actEnded, "")
	case run.Incident.RevocationStarted && (before.Incident == nil || !before.Incident.RevocationStarted):
		l.add(e, inWindow, sectionMoves, actRevokedReplaced, "")
	case len(run.AnchorRemovals) > len(before.AnchorRemovals):
		l.add(e, inWindow, sectionMoves, actRemovedTrust, "")
	case len(run.TakeBack) > 0 && !slices.Equal(run.TakeBack, before.TakeBack):
		refs := make([]string, len(run.TakeBack))
		for i, identity := range run.TakeBack {
			refs[i] = "identity:" + identity
		}
		l.add(e, inWindow, sectionMoves, actTookBack, "", refs...)
	case run.Status == migration.RunRollingBack && before.Status != migration.RunRollingBack:
		l.add(e, inWindow, sectionMoves, actTookAllBack, "")
	case before.Status == migration.RunRunning && run.Status == migration.RunPaused && run.AwaitingConfirmation == "":
		l.add(e, inWindow, sectionMoves, actStopped, "")
	case before.Status == migration.RunPaused && run.Status == migration.RunRunning:
		l.add(e, inWindow, sectionMoves, actWentOn, before.AwaitingConfirmation)
	}
}

// decisions returns what was decided, oldest first, with the names of what each was about.
func (a *API) decisions(ctx context.Context, tenantID string, l *decisionLog) ([]IncidentDecision, error) {
	slices.SortStableFunc(l.items, func(x, y IncidentDecision) int { return x.At.Compare(y.At) })
	for i := range l.items {
		var names []string
		for _, ref := range l.items[i].refs {
			name, err := a.refName(ctx, tenantID, ref)
			if err != nil {
				return nil, err
			}
			names = append(names, name)
		}
		if len(names) > 0 {
			l.items[i].Subject = strings.Join(names, ", ")
		}
	}
	return l.items, nil
}

// refName names one "kind:id" reference, or returns its ID when nothing names it any more.
func (a *API) refName(ctx context.Context, tenantID, ref string) (string, error) {
	kind, id, _ := strings.Cut(ref, ":")
	name, err := "", error(nil)
	switch kind {
	case "identity":
		var identity store.Identity
		identity, err = a.store.GetIdentity(ctx, tenantID, id)
		name = identity.Name
	case "authority":
		var authority store.CAAuthority
		authority, err = a.store.GetCAAuthority(ctx, tenantID, id)
		name = authority.CommonName
	case "certificate":
		var cert store.Certificate
		cert, err = a.store.GetCertificateByFingerprint(ctx, tenantID, id)
		name = cert.Subject
	}
	if err != nil && !store.IsNotFound(err) {
		return "", err
	}
	if name == "" {
		name = id
	}
	return name, nil
}

// EvidenceIncident is one incident that the window touches, with what it covers.
type EvidenceIncident struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Source      string            `json:"source"`
	Reason      string            `json:"reason"`
	DeclaredAt  time.Time         `json:"declared_at"`
	DeclaredBy  string            `json:"declared_by,omitempty"`
	ClosedAt    *time.Time        `json:"closed_at,omitempty"`
	ClosedBy    string            `json:"closed_by,omitempty"`
	CoversCount int               `json:"covers_count"`
	Covers      []incidentCovered `json:"covers"`
}

// evidenceIncidentLimit bounds the incidents one report lists.
const evidenceIncidentLimit = 200

func (a *API) evidenceIncidents(ctx context.Context, tenantID string, rows []store.CompromiseIncident, from, through time.Time) ([]EvidenceIncident, error) {
	var out []EvidenceIncident
	for _, row := range rows {
		if row.DeclaredAt.After(through) || row.ClosedAt != nil && row.ClosedAt.Before(from) {
			continue
		}
		facts, err := a.incidentFacts(ctx, tenantID, row)
		if err != nil {
			return nil, err
		}
		item := EvidenceIncident{ID: row.ID, Title: incidentTitle(row), Source: row.Source, Reason: row.Reason,
			DeclaredAt: row.DeclaredAt.UTC(), DeclaredBy: row.DeclaredBy, ClosedAt: row.ClosedAt, ClosedBy: row.ClosedBy,
			CoversCount: len(row.Covers), Covers: []incidentCovered{}}
		for _, covered := range row.Covers[:min(len(row.Covers), incidentNamedItems)] {
			item.Covers = append(item.Covers, incidentCovered{Kind: covered.Kind, Ref: covered.Ref, Name: a.coveredName(facts, covered)})
		}
		out = append(out, item)
	}
	slices.SortStableFunc(out, func(x, y EvidenceIncident) int { return x.DeclaredAt.Compare(y.DeclaredAt) })
	return out, nil
}

// coveredName is the certificate's or authority's subject name, as the certificate says it.
func (a *API) coveredName(facts incidentFacts, covered store.CoveredCredential) string {
	name := facts.names[covered]
	if covered.Kind != store.CoveredAuthority {
		return name
	}
	for _, authority := range facts.authorities {
		if authority.ID == covered.Ref {
			if info, err := certinfo.Inspect([]byte(authority.CertificatePEM)); err == nil && info.Subject != "" {
				return info.Subject
			}
		}
	}
	return name
}

// nameSites fills in which identity and destination each row of the exposure is.
func (a *API) nameSites(ctx context.Context, tenantID string, rows []CompromiseExposure) error {
	ids := make([]string, 0, len(rows))
	for _, row := range rows {
		ids = append(ids, row.EndpointID)
	}
	sites, err := a.store.DestinationSites(ctx, tenantID, ids)
	if err != nil {
		return err
	}
	for i := range rows {
		rows[i].Site, rows[i].Destination = sites[rows[i].EndpointID].Site, sites[rows[i].EndpointID].Destination
	}
	return nil
}

// namePeopleIn adds the name that each person's sign-in brought, so that a report that is
// read without the product still says who.
func (a *API) namePeopleIn(ctx context.Context, tenantID string, r *EvidenceReport) error {
	var subjects []string
	for _, d := range r.Decisions {
		subjects = append(subjects, d.DecidedBy)
	}
	names, err := a.store.SubjectNames(ctx, tenantID, subjects)
	if err != nil {
		return err
	}
	for i := range r.Decisions {
		r.Decisions[i].DecidedByPerson = names[r.Decisions[i].DecidedBy]
	}
	return nil
}
