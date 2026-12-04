// SPDX-License-Identifier: LicenseRef-trstctl-EE

package billing

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/usage"
)

// Reconciliation of metered totals against the event history (epic L2).
//
// The meters are written by a recorder the serving process runs; the event log
// is written by the orchestrator under AN-2. They are two independent records
// of the same activity, and an invoice should only be signed when they AGREE —
// a counter that drifted from the log is exactly the "quietly wrong number"
// the signable gate exists to keep off invoices.
//
// Not every meter has an independent source. certificates_issued does: every
// managed-leaf mint records a certificate event. Its immutable completion receipt
// retains the mint's fingerprint and event time, including renewals. Replaying
// the source log rebuilds those facts independently of usage counters. A gauge
// sampled from live state has no event to recount, and the honest document
// says so per line instead of implying every number was cross-checked.

// EvidenceReconciler recounts what the event history says happened in a
// period. ok=false means this deployment has no reconciliation source (an
// in-memory install), which the caller treats as unsignable rather than as
// agreement.
type EvidenceReconciler interface {
	IssuedInPeriod(ctx context.Context, tenantID string, from, to time.Time) (count int64, ok bool, err error)
}

// ReconciliationLine is one meter's cross-check, on the document.
// GaugeHistoryReconciler (A91) recounts a gauge meter at an instant from a
// record independent of the gauge's own counter: agents from agent lifecycle
// receipts, secrets_stored from application-secret mutation receipts, tenants
// from the core tenant registration projection. PGStore implements it; a
// reconciler without it leaves gauge lines unchecked as before.
type GaugeHistoryReconciler interface {
	GaugeAt(ctx context.Context, tenantID, meter string, at time.Time) (GaugeRecount, error)
}

// GaugeRecount is one independent recount. Checked false means no independent
// record vouches for the whole number; Note then says which part is missing.
type GaugeRecount struct {
	Count   int64
	Checked bool
	Source  string
	Note    string
}

type ReconciliationLine struct {
	Meter string `json:"meter"`
	// Metered is the durable counter's total for the period.
	Metered int64 `json:"metered"`
	// EventHistory is the independent recount, meaningful only when Checked.
	EventHistory int64 `json:"event_history"`
	// Checked says an independent source existed and was consulted. A line
	// with Checked=false and Matches=false is "nothing to check against",
	// which is a different fact from "checked and diverged".
	Checked bool `json:"checked"`
	Matches bool `json:"matches"`
	// Source names what the recount came from, so an auditor can repeat it.
	Source string `json:"source,omitempty"`
	Note   string `json:"note,omitempty"`
}

const issuanceSource = "certificate event completion receipts (distinct managed-leaf fingerprints, first mint event time within the period)"

// ReconcileEvidence cross-checks the period's metered lines.
//
// Only certificates_issued has an independent recount today; other meters get
// a line saying no independent source exists. The empty-both case still emits
// a checked line: "the meter says zero and the log says zero" is a real
// finding for a period being invoiced at zero.
func ReconcileEvidence(ctx context.Context, rec EvidenceReconciler, p EvidencePeriod, lines []EvidenceLine) ([]ReconciliationLine, error) {
	if rec == nil {
		return nil, nil
	}
	var metered int64
	for _, l := range lines {
		if l.Meter == usage.MeterCertificatesIssued {
			metered = l.Value
		}
	}
	events, ok, err := rec.IssuedInPeriod(ctx, p.CustomerID, p.Start, p.End)
	if err != nil {
		return nil, fmt.Errorf("billing: recount issued certificates: %w", err)
	}
	out := []ReconciliationLine{{
		Meter:        usage.MeterCertificatesIssued,
		Metered:      metered,
		EventHistory: events,
		Checked:      ok,
		Matches:      ok && metered == events,
		Source:       issuanceSource,
	}}
	if !ok {
		out[0].Source = ""
		out[0].Note = "issuance history is unavailable or unverified, including older issuer records containing only serial numbers; the measured value is retained, not treated as a verified zero"
	}
	gauges, _ := rec.(GaugeHistoryReconciler)
	for _, l := range lines {
		if l.Meter == usage.MeterCertificatesIssued {
			continue
		}
		line := ReconciliationLine{
			Meter: l.Meter, Metered: l.Value,
			Checked: false, Matches: false,
			Note: "no independent event source for this meter; the metered value stands alone",
		}
		if gauges != nil {
			// A91: a gauge is a stock; recount it. C0207: the billed line is
			// the period's peak, and what the history can vouch for is the
			// closing sample at the instant it was taken, so a change between
			// that sample and the period end is not a divergence. A bucket
			// with no recorded instant is recounted at the period end.
			at, metered := p.End, l.Value
			if !l.closingAt.IsZero() {
				at, metered = l.closingAt, l.closing
			}
			recount, err := gauges.GaugeAt(ctx, p.CustomerID, l.Meter, at)
			if err != nil {
				return nil, fmt.Errorf("billing: recount %s: %w", l.Meter, err)
			}
			line.Metered = metered
			line.EventHistory, line.Checked, line.Source, line.Note = recount.Count, recount.Checked, recount.Source, recount.Note
			line.Matches = recount.Checked && recount.Count == metered
			if !l.closingAt.IsZero() && recount.Checked {
				line.Note = fmt.Sprintf("the billed value is the period's peak (%d); the recount checks the closing sample taken at %s",
					l.Value, l.closingAt.UTC().Format(time.RFC3339))
			}
		}
		out = append(out, line)
	}
	return out, nil
}

// reconciliationBlocksSigning returns the refusal reason when a checked line
// diverged, or when the period was signable-by-coverage but nothing could be
// checked at all. Divergence and unverifiability both keep a signature off the
// document — the signature is precisely the claim that the number was stood
// behind, and "we could not check" must not be signed as "we checked".
func reconciliationBlocksSigning(recon []ReconciliationLine) (string, bool) {
	if len(recon) == 0 {
		return "The period's usage was never reconciled against the event history: no reconciliation " +
			"source is attached. A signature is the claim that this figure was checked, so an " +
			"unchecked figure cannot carry one.", true
	}
	for _, r := range recon {
		if r.Checked && !r.Matches {
			return fmt.Sprintf(
				"The %s meter reads %d but the event history records %d for this period. A counter "+
					"that disagrees with the log must not be invoiced from; one of the two records is "+
					"wrong and a signature would pick a side silently.",
				r.Meter, r.Metered, r.EventHistory), true
		}
	}
	if !recon[0].Checked {
		return "The period's primary meter could not be reconciled: " + recon[0].Note + ". A signature " +
			"is the claim that the figure was checked against an independent record.", true
	}
	return "", false
}
