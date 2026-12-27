// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"context"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/store"
)

// pageSize bounds each keyset page when reading credential inventory tables.
const pageSize = 500

// CredentialRisk is one scored credential, ready to sort, filter, and serve.
type CredentialRisk struct {
	CredentialID string         `json:"credential_id"`
	Subject      string         `json:"subject"`
	Kind         string         `json:"kind"`
	Privilege    PrivilegeClass `json:"privilege"`
	Sensitivity  Sensitivity    `json:"sensitivity"`
	Exposure     int            `json:"exposure"`
	OwnerActive  bool           `json:"owner_active"`
	ExpiresAt    time.Time      `json:"expires_at,omitzero"`
	Score        float64        `json:"score"`
	Components   Components     `json:"components"`
	// KeyFindings says why the certificate's key itself must be replaced: it is
	// weak (too small, a known defect) or on the distrust list. It raises Score
	// to the floor every other posture view gives the same key, whatever the six
	// factors say.
	KeyFindings  []string `json:"key_findings,omitempty"`
	GraphNodeID  string   `json:"-"`
	EvidenceRefs []string `json:"-"`
	// Facts are the places and key verdicts the contextual ranking reads.
	Facts Facts `json:"-"`
}

// ScoreInventory builds the tenant's credential graph (F21) and scores every
// certificate in the inventory, returning them ranked by score descending. Reads
// are tenant-scoped through the store (AN-1).
func ScoreInventory(ctx context.Context, st *store.Store, tenantID string) ([]CredentialRisk, error) {
	built, err := graph.Build(ctx, st, tenantID)
	if err != nil {
		return nil, err
	}
	g := &reachOnce{g: built}
	now := time.Now()
	use, err := loadInventoryUse(ctx, st, tenantID)
	if err != nil {
		return nil, err
	}

	var out []CredentialRisk
	after := store.ZeroUUID
	for {
		page, err := st.ListCertificatesPage(ctx, tenantID, after, nil, pageSize, nil)
		if err != nil {
			return nil, err
		}
		for _, c := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !use.inUse(c) {
				continue
			}
			out = append(out, scoreCertificate(g, c, now, use.ownCA(c)))
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].ID
	}

	SortByScore(out)
	return out, nil
}

// inventoryUse says which certificate rows are credentials someone acts on. A
// superseded certificate was replaced by its renewal, unless a rollback put it back
// into service. A revoked one is no longer trusted, one that no scan finds any more is
// gone, and a root that a host trusts is no credential of anyone here: none of these is
// ranked. The tenant's own CA certificates are custodied by the
// CA hierarchy: they are not orphaned, and their rotation starts at issuance.
type inventoryUse struct {
	restored map[string]bool
	ownCAs   map[string]bool
	// renewing holds the certificates that end soon and are renewed in time by themselves.
	renewing map[string]bool
}

func loadInventoryUse(ctx context.Context, st *store.Store, tenantID string) (inventoryUse, error) {
	restored, err := st.CertificateFingerprintsRestoredByRollback(ctx, tenantID)
	if err != nil {
		return inventoryUse{}, err
	}
	authorities, err := st.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return inventoryUse{}, err
	}
	ownCAs := make(map[string]bool, len(authorities))
	for _, authority := range authorities {
		info, err := certinfo.Inspect([]byte(authority.CertificatePEM))
		if err != nil || !info.IsCA {
			continue
		}
		ownCAs[strings.ToLower(info.SHA256Fingerprint)] = true
	}
	renewing, err := st.CertificatesRenewing(ctx, tenantID, time.Now())
	if err != nil {
		return inventoryUse{}, err
	}
	return inventoryUse{restored: restored, ownCAs: ownCAs, renewing: renewing}, nil
}

func (u inventoryUse) inUse(c store.Certificate) bool {
	switch c.Status {
	case "revoked", store.CertificateNotFound, store.CertificateTrustAnchor:
		return false
	case "superseded":
		return u.restored[c.Fingerprint]
	default:
		return true
	}
}

func (u inventoryUse) ownCA(c store.Certificate) bool {
	return u.ownCAs[strings.ToLower(c.Fingerprint)] || c.Source == store.CertificateSourceProtocolRA
}

// keyVerdict rates the certificate's key and chain from its bytes, or from the
// recorded names when the row kept none.
func keyVerdict(c store.Certificate) keyposture.Verdict {
	raw := c.CertificatePEM
	if len(raw) == 0 {
		raw = c.CertificateDER
	}
	if len(raw) > 0 {
		if v, err := keyposture.RateCertificateBytes(raw); err == nil {
			return v
		}
	}
	return keyposture.RateRecordedFacts(c.Issuer, c.KeyAlgorithm, c.KeyBits, c.SignatureAlgorithm)
}

func keyFindings(v keyposture.Verdict) []string {
	var out []string
	if v.Weak() {
		out = append(out, "weak key: "+strings.Join(v.WeakReasons, "; "))
	}
	if v.Distrusted() {
		finding := "distrusted: " + v.DistrustEntry
		if v.DistrustReason != "" {
			finding += " (" + v.DistrustReason + ")"
		}
		out = append(out, finding)
	}
	return out
}

// scoreCertificate derives a certificate's signals (exposure from the graph, the
// rest from the inventory row) and scores it. ownCA marks a certificate the
// installation custodies itself: a tenant CA or its protocol RA.
func scoreCertificate(g reacher, c store.Certificate, now time.Time, ownCA bool) CredentialRisk {
	exposure := credentialExposure(g, "cert:"+c.ID)
	priv := inferPrivilege(c, exposure)
	sens := inferSensitivity(c)
	ownerActive := ownCA || (c.OwnerID != nil && *c.OwnerID != "")

	lastRotated := deref(c.RenewedAt)
	if lastRotated.IsZero() && (ownCA || managedIssuanceSource(c.Source)) {
		// First issuance is the start of the current credential generation. A
		// certificate trstctl just issued is not infinitely stale. Imported and
		// discovered certificates remain unknown until renewal evidence exists.
		lastRotated = deref(c.NotBefore)
		if lastRotated.IsZero() {
			lastRotated = c.CreatedAt
		}
	}

	sc := Compute(Signals{
		Now:         now,
		NotBefore:   deref(c.NotBefore),
		NotAfter:    deref(c.NotAfter),
		Exposure:    exposure,
		Privilege:   priv,
		LastRotated: lastRotated,
		OwnerActive: ownerActive,
		Sensitivity: sens,
	})
	verdict := keyVerdict(c)
	return CredentialRisk{
		CredentialID: c.ID, Subject: c.Subject, Kind: "certificate",
		Privilege: priv, Sensitivity: sens, Exposure: exposure,
		OwnerActive: ownerActive, ExpiresAt: deref(c.NotAfter),
		Score: max(sc.Total, float64(verdict.RiskFloor())), Components: sc.Components,
		KeyFindings: keyFindings(verdict),
		GraphNodeID: "cert:" + c.ID, EvidenceRefs: []string{"credential:" + c.ID},
		Facts: Facts{Distrusted: verdict.DistrustEntry, DistrustWhy: verdict.DistrustReason,
			NeedsRenewal: !ownCA && !store.CertificateExpectedEphemeralExpiry(c)},
	}
}

func managedIssuanceSource(source string) bool {
	return source == "issued" || source == store.CertificateSourceCASigned || source == "lifecycle" || strings.HasPrefix(source, "protocol:") || strings.HasPrefix(source, "broker:") || strings.HasPrefix(source, "attested:")
}

// credentialExposure counts the resources reachable from a credential node in
// the graph — its deployment-and-access footprint.
func credentialExposure(g reacher, nodeID string) int {
	return len(g.Reach(nodeID).ByKind[graph.KindResource])
}

// reacher answers "what does this node reach" for scoring.
type reacher interface {
	Reach(id string) graph.Impact
}

// reachOnce remembers the last node's answer. Scoring asks about a credential
// twice in a row (its exposure, then its full impact), and the walk is the
// costly part of a risk report (N0237). One entry is enough and keeps memory
// flat; it is used by one goroutine for one request.
type reachOnce struct {
	g    reacher
	id   string
	last graph.Impact
	set  bool
}

func (r *reachOnce) Reach(id string) graph.Impact {
	if !r.set || r.id != id {
		r.id, r.last, r.set = id, r.g.Reach(id), true
	}
	return r.last
}

// inferPrivilege derives a privilege class: a wildcard certificate or one that
// reaches many resources grants the most; a broadly-scoped one is standard.
func inferPrivilege(c store.Certificate, exposure int) PrivilegeClass {
	switch {
	// Everything below a CA certificate stops validating with it.
	case c.Source == store.CertificateSourceCASigned || isWildcard(c) || exposure >= 8:
		return PrivilegeHigh
	case len(c.SANs) > 3 || exposure >= 2:
		return PrivilegeStandard
	default:
		return PrivilegeLow
	}
}

// inferSensitivity infers sensitivity from a certificate's names: a wildcard
// covers a whole namespace (high); several names is medium.
func inferSensitivity(c store.Certificate) Sensitivity {
	switch {
	case c.Source == store.CertificateSourceCASigned || isWildcard(c):
		return SensitivityHigh
	case len(c.SANs) > 1:
		return SensitivityMedium
	default:
		return SensitivityLow
	}
}

func isWildcard(c store.Certificate) bool {
	if strings.Contains(c.Subject, "*.") {
		return true
	}
	for _, s := range c.SANs {
		if strings.HasPrefix(s, "*.") {
			return true
		}
	}
	return false
}

func deref(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// SortByScore orders credentials by score descending, ties broken by id.
func SortByScore(rs []CredentialRisk) {
	sort.Slice(rs, func(i, j int) bool {
		if rs[i].Score != rs[j].Score {
			return rs[i].Score > rs[j].Score
		}
		return rs[i].CredentialID < rs[j].CredentialID
	})
}

// SortByExpiry orders credentials by soonest expiry first; credentials with no
// expiry sort last.
func SortByExpiry(rs []CredentialRisk) {
	sort.Slice(rs, func(i, j int) bool {
		ei, ej := rs[i].ExpiresAt, rs[j].ExpiresAt
		if ei.IsZero() != ej.IsZero() {
			return !ei.IsZero()
		}
		if !ei.Equal(ej) {
			return ei.Before(ej)
		}
		return rs[i].CredentialID < rs[j].CredentialID
	})
}

// Filter narrows a scored list.
type Filter struct {
	MinScore     float64
	MinPrivilege *PrivilegeClass
	OwnerActive  *bool
}

// Apply returns the credentials matching the filter, preserving order.
func (f Filter) Apply(rs []CredentialRisk) []CredentialRisk {
	out := make([]CredentialRisk, 0, len(rs))
	for _, r := range rs {
		if r.Score < f.MinScore {
			continue
		}
		if f.MinPrivilege != nil && r.Privilege < *f.MinPrivilege {
			continue
		}
		if f.OwnerActive != nil && r.OwnerActive != *f.OwnerActive {
			continue
		}
		out = append(out, r)
	}
	return out
}
