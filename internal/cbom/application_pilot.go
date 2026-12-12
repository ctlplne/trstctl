// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/pqc/compatlab"
	"trstctl.com/trstctl/internal/store"
)

// PilotPlan comes from the independently reviewed service list. The public
// key included in a report cannot choose its own trust anchor.
type PilotPlan struct {
	ID          string `json:"id"`
	AuthorityID string `json:"authority_id"`
	KeyDigest   string `json:"key_digest"`
}

func (p *PilotPlan) digest() string {
	if p == nil {
		return ""
	}
	return scopeDigest(p)
}

func (s CatalogService) hasPilot() bool {
	return slices.ContainsFunc(s.Certificates, func(c CatalogCertificate) bool { return c.Pilot != nil })
}

func (c CatalogCertificate) validatePilot(seen map[string]bool) error {
	p := c.Pilot
	if p == nil {
		return nil
	}
	id, err := uuid.Parse(p.ID)
	if err != nil || id == uuid.Nil || id.String() != p.ID || seen[p.ID] || !present(p.AuthorityID) || len(p.AuthorityID) > 120 || !traceHash(p.KeyDigest) {
		return errors.New("each pilot needs a distinct UUID, issuing authority and trusted public key digest")
	}
	if !present(c.ReviewID) || !validDigest(c.Fingerprint) || len(c.Targets) == 0 || len(c.Targets) > store.MaxApplicationBackends {
		return errors.New("bind the pilot to a reviewed certificate and its listeners")
	}
	seen[p.ID] = true
	return nil
}

// PilotSnapshot contains exactly the public facts the pilot signer binds.
// Keep mutable projection timestamps and the eventual signature out of this
// record so a stored report can be reconstructed without a database.
type PilotSnapshot struct {
	ID                     string      `json:"id"`
	TenantID               string      `json:"tenant_id"`
	AuthorityID            string      `json:"authority_id"`
	Name                   string      `json:"name"`
	Status                 string      `json:"status"`
	CreatedAt              time.Time   `json:"created_at"`
	RequireObservedTraffic bool        `json:"require_observed_traffic"`
	Waves                  []PilotWave `json:"waves"`
}

type PilotWave struct {
	Index   int                    `json:"index"`
	Name    string                 `json:"name"`
	Status  string                 `json:"status"`
	Targets []store.PQCPilotTarget `json:"targets"`
	Results []store.PQCPilotResult `json:"results,omitempty"`
}

func SnapshotPilot(p store.PQCPilot) PilotSnapshot {
	out := PilotSnapshot{ID: p.ID, TenantID: p.TenantID, Name: p.Name, AuthorityID: p.AuthorityID, Status: p.Status, CreatedAt: p.CreatedAt.UTC(), RequireObservedTraffic: p.RequireObservedTraffic}
	for _, w := range p.Waves {
		out.Waves = append(out.Waves, PilotWave{Index: w.Index, Name: w.Name, Status: w.Status, Targets: w.Targets, Results: w.Results})
	}
	return out
}

// Report uses the same evidence at signing and during offline review. A
// skipped wave still contributes its entire list of expected targets.
func (p PilotSnapshot) Report(at int64) (compatlab.Report, error) {
	cohort := compatlab.Cohort{Name: p.Name, EndpointProbes: true, RequireObservedTraffic: p.RequireObservedTraffic}
	for _, w := range p.Waves {
		for _, target := range w.Targets {
			cohort.Targeted = append(cohort.Targeted, target.TargetID)
		}
		for _, r := range w.Results {
			observed := compatlab.Result{ClientID: r.TargetID, Outcome: compatlab.Outcome(r.Outcome), HandshakeBytes: r.ChainBytes, LatencyMS: int(r.HandshakeMillis), Detail: r.Detail}
			if r.Traffic != nil {
				observed.Traffic = r.Traffic.Outcome
			}
			cohort.Results = append(cohort.Results, observed)
		}
	}
	report, err := compatlab.BuildReport(p.TenantID, p.AuthorityID, cohort, at)
	if err != nil {
		return report, err
	}
	report.PilotDigest = scopeDigest([]any{"trstctl.pqc.pilot.v1", p})
	if report.PilotDigest == "" {
		return compatlab.Report{}, errors.New("cannot encode pilot observations")
	}
	return report, nil
}

type PilotEvidence struct {
	// Issuer comes from the selected certificate, independently of the
	// authority the operator entered when requesting the pilot.
	Issuer       string        `json:"issuer,omitempty"`
	Observation  PilotSnapshot `json:"observation"`
	SignedReport string        `json:"signed_report,omitempty"`
}

type PilotCheck struct {
	IdentityID        string          `json:"identity_id"`
	ID                string          `json:"id"`
	AuthorityID       string          `json:"authority_id"`
	Issuer            string          `json:"issuer,omitempty"`
	State             string          `json:"state"`
	SignatureVerified bool            `json:"signature_verified"`
	Expected          int             `json:"expected"`
	Confirmed         int             `json:"confirmed"`
	Results           []PilotListener `json:"results,omitempty"`
}

type PilotListener struct {
	TargetID  string     `json:"target_id"`
	State     string     `json:"state"`
	Relay     string     `json:"relay,omitempty"`
	Traffic   string     `json:"traffic,omitempty"`
	FindingID string     `json:"finding_id,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

func (e PilotEvidence) verify(pin string) (compatlab.Report, error) {
	var signed compatlab.SignedReport
	invalid := errors.New("pilot report, scope or signature mismatch")
	if json.Unmarshal([]byte(e.SignedReport), &signed) != nil || "sha256:"+crypto.SHA256Hex(signed.PublicKeyDER) != pin {
		return compatlab.Report{}, invalid
	}
	if err := signed.Verify(map[string]crypto.PublicKey{signed.KeyID: {Algorithm: signed.Algorithm, DER: signed.PublicKeyDER}}); err != nil {
		return compatlab.Report{}, invalid
	}
	expected, err := e.Observation.Report(signed.Report.GeneratedAt)
	if err != nil {
		return compatlab.Report{}, err
	}
	a, err := expected.CanonicalBytes()
	if err != nil {
		return compatlab.Report{}, err
	}
	b, err := signed.Report.CanonicalBytes()
	if err != nil || !bytes.Equal(a, b) {
		return compatlab.Report{}, invalid
	}
	return expected, nil
}

func (cat ApplicationCatalog) assessPilot(now, started time.Time, c CatalogCertificate, e *PilotEvidence, verified map[[2]string]BackendVerification, gap func(string, string, string)) PilotCheck {
	plan := c.Pilot
	check := PilotCheck{IdentityID: c.IdentityID, ID: plan.ID, AuthorityID: plan.AuthorityID, Expected: len(c.Targets)}
	fail := func(reason string) PilotCheck {
		check.State = reason
		gap(c.IdentityID, "", reason)
		return check
	}
	if e == nil {
		return fail("pilot_missing")
	}
	p := e.Observation
	check.Issuer = e.Issuer
	switch {
	case p.TenantID != cat.TenantID || p.ID != plan.ID:
		return fail("pilot_scope_changed")
	case e.Issuer != plan.AuthorityID || p.AuthorityID != plan.AuthorityID:
		return fail("pilot_issuer_unconfirmed")
	case p.Status == "running":
		return fail("pilot_running")
	case p.Status != "completed" && p.Status != "halted":
		return fail("pilot_incomplete")
	}
	report, err := e.verify(plan.KeyDigest)
	if err != nil {
		return fail("pilot_signature_unconfirmed")
	}
	check.SignatureVerified = true
	if p.CreatedAt.IsZero() || p.CreatedAt.Before(started) || p.CreatedAt.Before(cat.ObservedAt) || p.CreatedAt.After(now) || report.GeneratedAt < p.CreatedAt.Unix() || report.GeneratedAt > now.Unix() {
		return fail("pilot_stale")
	}
	targets := map[string]store.PQCPilotTarget{}
	results := map[string]store.PQCPilotResult{}
	for i, w := range p.Waves {
		skippedAfterHalt := p.Status == "halted" && w.Status == "skipped"
		if w.Index != i+1 || len(w.Targets) == 0 || (w.Status != "assessed" && !skippedAfterHalt) {
			return fail("pilot_incomplete")
		}
		members := map[string]bool{}
		for _, t := range w.Targets {
			if _, duplicate := targets[t.TargetID]; duplicate {
				return fail("pilot_scope_changed")
			}
			targets[t.TargetID] = t
			members[t.TargetID] = true
		}
		for _, r := range w.Results {
			if !members[r.TargetID] || w.Status != "assessed" {
				return fail("pilot_scope_changed")
			}
			delete(members, r.TargetID)
			results[r.TargetID] = r
		}
	}
	if len(targets) != len(c.Targets) {
		return fail("pilot_scope_changed")
	}
	usedFindings := map[string]bool{}
	for _, want := range c.Targets {
		t, ok := targets[want.TargetID]
		if !ok {
			return fail("pilot_scope_changed")
		}
		r := results[want.TargetID]
		b := verified[[2]string{c.IdentityID, want.TargetID}]
		row := PilotListener{TargetID: want.TargetID, Relay: r.Outcome}
		tr := r.Traffic
		if tr != nil {
			row.Traffic = tr.Outcome
			row.FindingID = tr.FindingID
			row.LastSeen = tr.LastSeen
		}
		switch {
		case b.CheckedAt == nil:
			row.State = "pilot_listener_unconfirmed"
		case b.Address != t.Address || b.ServerName != t.ServerName || !strings.EqualFold(t.Fingerprint, c.Fingerprint):
			row.State = "pilot_scope_changed"
		case r.Outcome != string(compatlab.OutcomeNegotiated) || !validDigest(r.EvidenceDigest):
			row.State = "pilot_probe_unconfirmed"
		case r.ObservedAt.Unix() < p.CreatedAt.Unix() || r.ObservedAt.Unix() > report.GeneratedAt || r.ObservedAt.After(now) || now.Sub(r.ObservedAt) >= ApplicationObservationLifetime:
			row.State = "pilot_stale"
		case !p.RequireObservedTraffic || tr == nil || tr.Outcome != compatlab.TrafficObserved || !present(tr.FindingID) || usedFindings[tr.FindingID] || tr.LastSeen == nil || (tr.Server != t.Address && !slices.Contains(t.ObservedAddresses, tr.Server)):
			row.State = "pilot_traffic_unconfirmed"
		case tr.LastSeen.Before(r.ObservedAt) || tr.LastSeen.After(now) || tr.LastSeen.Unix() > report.GeneratedAt || now.Sub(*tr.LastSeen) >= ApplicationObservationLifetime:
			row.State = "pilot_stale"
		// The signature timestamp is in whole seconds. Within that
		// second the order of the two events is ambiguous.
		case b.CheckedAt.Unix() <= report.GeneratedAt:
			row.State = "pilot_needs_readback"
		default:
			usedFindings[tr.FindingID] = true
			row.State = "confirmed"
			check.Confirmed++
		}
		if row.State != "confirmed" {
			gap(c.IdentityID, row.TargetID, row.State)
		}
		check.Results = append(check.Results, row)
	}
	switch {
	case p.Status == "halted" || report.Verdict.Halt:
		return fail("pilot_halted")
	case check.Confirmed != check.Expected:
		check.State = "pilot_incomplete"
	case !report.Verdict.Ready:
		return fail("pilot_incomplete")
	default:
		check.State = "confirmed"
	}
	return check
}
