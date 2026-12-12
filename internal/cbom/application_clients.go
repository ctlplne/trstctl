// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Bound the expanded matrix before allocating rows. The input can describe
// many client/target pairs with just two short arrays.
const MaxClientChecks = 1500
const MaxClientsPerCertificate = 64

// DecodeClientReceipt reads one original JSON object from a client runner.
// The reviewed row adds the digest of those exact bytes.
func DecodeClientReceipt(raw []byte) (ClientReport, error) {
	var r ClientReport
	if err := decodeReviewDocument(raw, &r); err != nil {
		return ClientReport{}, err
	}
	if r.EvidenceDigest != "" || !present(r.Client) {
		return ClientReport{}, errors.New("supply an original client result without the catalog digest")
	}
	return r, nil
}

// ClientReport is supplied by a client test runner. Its digest references
// one receipt. Signing an inventory records the assertion and its source,
// without turning the relay into a witness of a client handshake.
type ClientReport struct {
	Client              string    `json:"client"`
	TargetID            string    `json:"target_id"`
	ScopeDigest         string    `json:"scope_digest"`
	Outcome             string    `json:"outcome"`
	ObservedFingerprint string    `json:"observed_fingerprint,omitempty"`
	ObservedAt          time.Time `json:"observed_at"`
	EvidenceDigest      string    `json:"evidence_digest"`
}

type ClientCheck struct {
	IdentityID  string         `json:"identity_id"`
	ScopeDigest string         `json:"scope_digest"`
	Expected    int            `json:"expected"`
	Accepted    int            `json:"accepted"`
	Results     []ClientResult `json:"results"`
}

type ClientResult struct {
	Client   string        `json:"client"`
	TargetID string        `json:"target_id"`
	State    string        `json:"state"`
	Report   *ClientReport `json:"report,omitempty"`
}

func (s CatalogService) hasClients() bool {
	return slices.ContainsFunc(s.Certificates, func(c CatalogCertificate) bool { return len(c.Clients) > 0 })
}

func (c CatalogCertificate) validateClients(targets, receipts map[string]bool, remaining *int) error {
	if len(c.Clients) == 0 && len(c.ClientReports) == 0 {
		return nil
	}
	if len(c.Clients) == 0 || len(c.Clients) > MaxClientsPerCertificate || len(targets) == 0 || len(targets) > *remaining/len(c.Clients) {
		return errors.New("list 1 to 64 clients per tested certificate and at most 1500 client and target pairs per application")
	}
	*remaining -= len(c.Clients) * len(targets)
	if !present(c.ReviewID) || !validDigest(c.Fingerprint) {
		return errors.New("client tests require a listener review and certificate fingerprint")
	}
	clients := map[string]bool{}
	for _, name := range c.Clients {
		if !present(name) || len(name) > 128 || strings.IndexFunc(name, unicode.IsControl) >= 0 || clients[name] {
			return errors.New("use distinct client and version labels up to 128 bytes without control characters")
		}
		clients[name] = true
	}
	seen := map[[2]string]bool{}
	for _, r := range c.ClientReports {
		k := [2]string{r.Client, r.TargetID}
		if !clients[r.Client] || !targets[r.TargetID] || seen[k] {
			return errors.New("supply at most one observation for each listed client and target")
		}
		seen[k] = true
		if !traceHash(r.ScopeDigest) || !traceHash(r.EvidenceDigest) || receipts[r.EvidenceDigest] || r.ObservedAt.IsZero() {
			return errors.New("each client result needs the reviewed scope digest, observation time and a distinct SHA-256 receipt digest")
		}
		receipts[r.EvidenceDigest] = true
		if r.Outcome != "accepted" && r.Outcome != "rejected" && r.Outcome != "unreachable" {
			return errors.New("client outcome must be accepted, rejected or unreachable")
		}
		if (r.Outcome == "accepted" || r.ObservedFingerprint != "") && !validDigest(r.ObservedFingerprint) {
			return errors.New("supply the observed certificate fingerprint for each accepted connection")
		}
	}
	return nil
}

// Approval and client tests bind to the same expected certificate and
// listener revisions. Refreshing observations does not change that intent.
func (c CatalogCertificate) expectedScope() CatalogCertificate {
	c.ClientReports = nil
	c.Clients = slices.Clone(c.Clients)
	slices.Sort(c.Clients)
	c.Targets = slices.Clone(c.Targets)
	slices.SortFunc(c.Targets, func(a, b CatalogTarget) int { return strings.Compare(a.TargetID, b.TargetID) })
	return c
}

func (c CatalogCertificate) clientListDigest() string {
	if len(c.Clients) == 0 {
		return ""
	}
	names := slices.Clone(c.Clients)
	slices.Sort(names)
	return scopeDigest(names)
}

func (c CatalogCertificate) clientReportsDigest() string {
	if len(c.ClientReports) == 0 {
		return ""
	}
	rows := slices.Clone(c.ClientReports)
	slices.SortFunc(rows, func(a, b ClientReport) int {
		if a.Client != b.Client {
			return strings.Compare(a.Client, b.Client)
		}
		return strings.Compare(a.TargetID, b.TargetID)
	})
	return scopeDigest(rows)
}

func (cat ApplicationCatalog) assessClients(now, started time.Time, s CatalogService, c CatalogCertificate, verified map[[2]string]BackendVerification, out *CatalogComparison) ClientCheck {
	scope := scopeDigest([]any{"trstctl.application.clients.v1", cat.TenantID, cat.ApplicationID, cat.Source, s.ref(), s.OwnerID, c.expectedScope()})
	check := ClientCheck{IdentityID: c.IdentityID, ScopeDigest: scope, Expected: len(c.Clients) * len(c.Targets)}
	reports := map[[2]string]*ClientReport{}
	for i := range c.ClientReports {
		r := &c.ClientReports[i]
		reports[[2]string{r.Client, r.TargetID}] = r
	}
	for _, t := range c.Targets {
		b, ok := verified[[2]string{c.IdentityID, t.TargetID}]
		for _, client := range c.Clients {
			r := reports[[2]string{client, t.TargetID}]
			row := ClientResult{Client: client, TargetID: t.TargetID, Report: r}
			switch {
			case r == nil:
				row.State = "client_missing"
			case scope == "" || r.ScopeDigest != scope:
				row.State = "client_scope_changed"
			case r.ObservedAt.Before(started) || r.ObservedAt.Before(cat.ObservedAt) || r.ObservedAt.After(now) || now.Sub(r.ObservedAt) >= ApplicationObservationLifetime:
				row.State = "client_stale"
			case r.Outcome == "rejected":
				row.State = "client_rejected"
			case r.Outcome == "unreachable":
				row.State = "client_unreachable"
			case !strings.EqualFold(r.ObservedFingerprint, c.Fingerprint):
				row.State = "client_wrong_certificate"
			case !ok || b.CheckedAt == nil:
				row.State = "client_target_unverified"
			case r.ObservedAt.After(*b.CheckedAt):
				row.State = "client_needs_readback"
			default:
				row.State = "accepted"
				check.Accepted++
			}
			if row.State != "accepted" {
				out.Gaps = append(out.Gaps, CatalogGap{Service: s.Service, Environment: s.Environment, IdentityID: c.IdentityID, TargetID: t.TargetID, Client: client, Reason: row.State})
			}
			check.Results = append(check.Results, row)
		}
	}
	return check
}
