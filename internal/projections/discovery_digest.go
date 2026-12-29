// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/risk"
	"trstctl.com/trstctl/internal/store"
)

const (
	// digestListed is how many findings one message names; it points to the Risk page for the rest.
	digestListed = 10
	// digestNewListed is how many new certificates one message names.
	digestNewListed = 10
	// digestNamesListed is how many names of one new certificate a message gives.
	digestNamesListed = 3
	// digestText bounds a name in a message. The scanned host wrote most of them.
	digestText = 120
)

// digestAlert is the outbox payload of a message that ends a scan. JSON is the contract with
// the notification worker; importing notify here would be a cycle.
type digestAlert struct {
	Kind        string `json:"kind"`
	TenantID    string `json:"tenant_id"`
	OperationID string `json:"operation_id"`
	Subject     string `json:"subject"`
	Detail      string `json:"detail"`
	Severity    string `json:"severity"`
	OwnerID     string `json:"owner_id,omitempty"`
	OwnerName   string `json:"owner_name,omitempty"`
	OwnerEmail  string `json:"owner_email,omitempty"`
}

// rankedDigestFinding is a finding with the place it holds on the risk page.
type rankedDigestFinding struct {
	store.DigestFinding
	score  float64
	reason string
	band   string
}

// digestGroup is what one receiver hears when a scan ends: the urgent findings of one owner,
// and, for the receiver of unowned findings, the certificates that nobody ordered.
type digestGroup struct {
	ownerID, ownerName, ownerEmail string
	urgent                         []rankedDigestFinding
	fresh                          []store.DigestFinding
}

// applyDiscoveryRunDigest sends one message for each owner when a scan ends, instead of one
// for each finding. What an earlier scan reported at the same urgency is not reported again.
// Everything it reads is in the read model at the run's end, and the time is the event's, so a
// rebuild writes the same marks and queues nothing a second time.
func (p *Projector) applyDiscoveryRunDigest(ctx context.Context, tx pgx.Tx, tenantID, runID string, at time.Time) error {
	open, err := p.store.OpenFindingsOfRunTx(ctx, tx, tenantID, runID)
	if err != nil {
		return err
	}
	_, sourceName, config, err := p.store.DiscoverySourceOfRunTx(ctx, tx, tenantID, runID)
	if err != nil {
		return err
	}
	var fresh []store.DigestFinding
	if newCertificateAlertsOn(config) {
		if fresh, err = p.store.NewUnissuedCertificatesOfRunTx(ctx, tx, tenantID, runID); err != nil {
			return err
		}
	}
	groups := map[string]*digestGroup{}
	group := func(f store.DigestFinding) *digestGroup {
		g := groups[f.OwnerID]
		if g == nil {
			g = &digestGroup{ownerID: f.OwnerID, ownerName: f.OwnerName, ownerEmail: f.OwnerEmail}
			groups[f.OwnerID] = g
		}
		return g
	}
	renewing, err := p.store.CertificatesRenewingTx(ctx, tx, tenantID, at)
	if err != nil {
		return err
	}
	marks := map[string]string{}
	for _, f := range open {
		// A root that a host trusts is no credential of the tenant, whatever its end.
		if risk.TrustedRootEntry(f.DiscoveryFinding) {
			continue
		}
		// The risk page decides the order and the finding's own score can only raise the urgency.
		ownRenewal := f.Kind == "x509_certificate" && renewing[strings.ToLower(f.Fingerprint)]
		if ownRenewal {
			// A copy of the certificate at another address is renewed by nobody.
			own, err := p.store.OwnCertificateAtTx(ctx, tx, tenantID, f.Fingerprint, f.Ref, at)
			if err != nil {
				return err
			}
			ownRenewal = own.IdentityID != "" || own.RenewedByClient
		}
		score, reason := risk.RankFinding(f.DiscoveryFinding, f.OwnerID != "", ownRenewal, at)
		own := f.RiskScore
		if ownRenewal {
			// The scan rated the end of the certificate, and that is taken care of.
			own = 0
		}
		band := risk.DiscoveryUrgency(max(own, int(score)))
		if band == "" || reportedCovers(f.Reported, band) {
			continue
		}
		g := group(f)
		g.urgent = append(g.urgent, rankedDigestFinding{DigestFinding: f, score: score, reason: reason, band: band})
		marks[f.ID] = band
	}
	if len(marks) == 0 && len(fresh) == 0 {
		return nil
	}
	if len(fresh) > 0 {
		// Nobody owns a certificate that nobody ordered.
		g := groups[""]
		if g == nil {
			g = &digestGroup{}
			groups[""] = g
		}
		g.fresh = fresh
	}
	if err := p.store.MarkDiscoveryFindingsReportedTx(ctx, tx, tenantID, marks); err != nil {
		return err
	}
	owners := make([]string, 0, len(groups))
	for id := range groups {
		owners = append(owners, id)
	}
	sort.Strings(owners)
	for _, id := range owners {
		g := groups[id]
		key := "urgent-risk-run:" + runID + ":" + map[bool]string{true: "none", false: id}[id == ""]
		payload, err := json.Marshal(g.alert(tenantID, key, sourceName))
		if err != nil {
			return fmt.Errorf("projections: encode discovery digest: %w", err)
		}
		if err := p.store.EnqueueDiscoveryDigestTx(ctx, tx, tenantID, "notification.risk", payload, key); err != nil {
			return err
		}
	}
	return nil
}

// newCertificateAlertsOn is the source's own switch for the part about certificates that
// nobody ordered. It is on unless the source says otherwise.
func newCertificateAlertsOn(config json.RawMessage) bool {
	var c struct {
		NewCertificateAlerts *bool `json:"new_certificate_alerts"`
	}
	if len(config) == 0 || json.Unmarshal(config, &c) != nil || c.NewCertificateAlerts == nil {
		return true
	}
	return *c.NewCertificateAlerts
}

func (g *digestGroup) alert(tenantID, key, sourceName string) digestAlert {
	sort.SliceStable(g.urgent, func(i, j int) bool {
		a, b := g.urgent[i], g.urgent[j]
		if a.score != b.score {
			return a.score > b.score
		}
		if a.Ref != b.Ref {
			return a.Ref < b.Ref
		}
		return a.ID < b.ID
	})
	critical := 0
	for _, f := range g.urgent {
		if f.band == "critical" {
			critical++
		}
	}
	severity := "warning"
	if critical > 0 {
		severity = "critical"
	}
	var b strings.Builder
	subject := "Scan " + quoteName(sourceName) + " found no urgent risk"
	if n := len(g.urgent); n > 0 {
		subject = fmt.Sprintf("Scan %s found %d urgent %s", quoteName(sourceName), n, plural(n, "risk", "risks"))
		fmt.Fprintf(&b, "%d of %d are critical. Worst first:", critical, n)
		for i, f := range g.urgent {
			if i == digestListed {
				fmt.Fprintf(&b, "\n%d more: open the Risk page to see them.", n-digestListed)
				break
			}
			fmt.Fprintf(&b, "\n%d. %s: %s Owner: %s.", i+1, digestPlace(f.DiscoveryFinding), sentence(oneline.Text(f.reason, 2*digestText)), digestOwner(f.DigestFinding))
		}
	}
	if n := len(g.fresh); n > 0 {
		if b.Len() > 0 {
			b.WriteString("\n\n")
		} else {
			subject = fmt.Sprintf("Scan %s found %d new %s that trstctl did not issue", quoteName(sourceName), n, plural(n, "certificate", "certificates"))
		}
		fmt.Fprintf(&b, "New and not from trstctl: %d. Nobody ordered %s through trstctl, and the inventory did not hold %s.",
			n, plural(n, "this certificate", "these"), plural(n, "it", "them"))
		for i, f := range g.fresh {
			if i == digestNewListed {
				fmt.Fprintf(&b, "\n%d more: open Discovery to see them.", n-digestNewListed)
				break
			}
			b.WriteString("\n- " + freshCertificateText(f.DiscoveryFinding))
		}
	}
	return digestAlert{
		Kind: "risk.urgent", TenantID: tenantID, OperationID: key, Subject: subject, Detail: b.String(),
		Severity: severity, OwnerID: g.ownerID, OwnerName: g.ownerName, OwnerEmail: g.ownerEmail,
	}
}

func digestOwner(f store.DigestFinding) string {
	if name := oneline.Text(f.OwnerName, digestText); name != "" {
		return name
	}
	return "none assigned"
}

// digestPlace is where a finding was seen: the endpoint, or the file with its path.
func digestPlace(f store.DiscoveryFinding) string {
	if place := oneline.Ends(f.Ref, digestText); place != "" {
		return place
	}
	return f.ID
}

func freshCertificateText(f store.DiscoveryFinding) string {
	var m struct {
		Subject  string   `json:"subject"`
		Issuer   string   `json:"issuer"`
		SANs     []string `json:"sans"`
		NotAfter string   `json:"not_after"`
	}
	_ = json.Unmarshal(f.Metadata, &m)
	parts := []string{digestPlace(f)}
	var names []string
	for _, name := range m.SANs {
		if name = oneline.Text(name, digestText); name != "" {
			names = append(names, name)
		}
	}
	if more := len(names) - digestNamesListed; more > 0 {
		names = append(names[:digestNamesListed], fmt.Sprintf("and %d more", more))
	}
	if len(names) > 0 {
		parts = append(parts, "names "+strings.Join(names, ", "))
	} else if subject := oneline.Text(m.Subject, digestText); subject != "" {
		parts = append(parts, "subject "+subject)
	}
	if issuer := oneline.Text(m.Issuer, digestText); issuer != "" {
		parts = append(parts, "issued by "+issuer)
	}
	if t, err := time.Parse(time.RFC3339, m.NotAfter); err == nil {
		parts = append(parts, "ends "+t.UTC().Format("2006-01-02"))
	}
	return strings.Join(parts, ", ")
}

func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return s + "."
}

func quoteName(name string) string {
	if name = oneline.Text(name, digestText); name == "" {
		return "of this source"
	}
	return `"` + name + `"`
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// reportedCovers says that a finding already reported in one band needs no message for another:
// the same band, or a worse one, was told before.
func reportedCovers(reported, band string) bool {
	return reported == band || reported == "critical"
}
