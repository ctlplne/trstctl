// SPDX-License-Identifier: BUSL-1.1

package risk

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/graph"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/store"
)

const highBlastRadiusThreshold = 4

// ContextualPriority is one scored credential with the blast-radius evidence
// and operator action needed to answer "what should I fix first" (CAP-POST-05).
type ContextualPriority struct {
	Rank                   int            `json:"rank"`
	CredentialID           string         `json:"credential_id"`
	Subject                string         `json:"subject"`
	Kind                   string         `json:"kind"`
	Severity               string         `json:"severity"`
	ContextualScore        float64        `json:"contextual_score"`
	BaseScore              float64        `json:"base_score"`
	BlastRadius            int            `json:"blast_radius"`
	ResourceBlastRadius    int            `json:"resource_blast_radius"`
	WorkloadBlastRadius    int            `json:"workload_blast_radius"`
	CredentialBlastRadius  int            `json:"credential_blast_radius"`
	CryptoAssetBlastRadius int            `json:"crypto_asset_blast_radius"`
	WeakCryptoContext      int            `json:"weak_crypto_context"`
	Privilege              PrivilegeClass `json:"privilege"`
	Sensitivity            Sensitivity    `json:"sensitivity"`
	OwnerActive            bool           `json:"owner_active"`
	ExpiresAt              time.Time      `json:"expires_at,omitzero"`
	Components             Components     `json:"components"`
	KeyFindings            []string       `json:"key_findings,omitempty"`
	PriorityReasons        []string       `json:"priority_reasons"`
	EvidenceRefs           []string       `json:"evidence_refs"`
	RecommendedAction      string         `json:"recommended_action"`
	// Reason is the one sentence that says why this row ranks where it does. Places lists
	// every place the credential was seen, endpoints first.
	Reason string   `json:"reason"`
	Places []string `json:"places"`
}

// ContextualPriorities scores tenant credentials, then raises priority when a
// credential's graph blast radius reaches resources or weak/quantum crypto
// assets. Reads stay tenant-scoped through the store and graph builder.
func ContextualPriorities(ctx context.Context, st *store.Store, tenantID string) ([]ContextualPriority, error) {
	priorities, _, err := ContextualReport(ctx, st, tenantID)
	return priorities, err
}

// ContextualReport is ContextualPriorities together with the certificate risk
// scores ScoreInventory would return, from one graph build and one walk per
// credential instead of two builds and three walks (N0237).
func ContextualReport(ctx context.Context, st *store.Store, tenantID string) ([]ContextualPriority, []CredentialRisk, error) {
	out, base, err := contextualReport(ctx, st, tenantID)
	if err != nil {
		return nil, nil, err
	}
	SortByScore(base)
	return out, base, nil
}

func contextualReport(ctx context.Context, st *store.Store, tenantID string) ([]ContextualPriority, []CredentialRisk, error) {
	built, err := graph.Build(ctx, st, tenantID)
	if err != nil {
		return nil, nil, err
	}
	g := &reachOnce{g: built}
	now := time.Now()
	assignments, err := st.ListOwnershipAssignments(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	assignmentByInventoryID := make(map[string]store.OwnershipAssignment, len(assignments))
	for _, assignment := range assignments {
		assignmentByInventoryID[assignment.InventoryID] = assignment
	}
	use, err := loadInventoryUse(ctx, st, tenantID)
	if err != nil {
		return nil, nil, err
	}

	var rows []*rankedRow
	var certificates []CredentialRisk
	certRows := map[string]*rankedRow{}
	after := store.ZeroUUID
	for {
		page, err := st.ListCertificatesPage(ctx, tenantID, after, nil, pageSize, nil)
		if err != nil {
			return nil, nil, err
		}
		// A closed site's certificate can stay active until its revocation is published.
		closed, err := st.ClosedSiteFingerprints(ctx, tenantID, certificateFingerprints(page))
		if err != nil {
			return nil, nil, err
		}
		for _, c := range page {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			if !use.inUse(c) {
				continue
			}
			base := scoreCertificate(g, c, now, use.ownCA(c))
			certificates = append(certificates, base)
			base.Facts.ClosedSite = closed[strings.ToLower(c.Fingerprint)]
			base.Facts.OnlyFiles = foundByScan(c.Source) && !use.ownCA(c)
			base.Facts.Renewing = use.renewing[strings.ToLower(c.Fingerprint)]
			if c.DeploymentLocation != "" {
				base.Facts.Places = []string{c.DeploymentLocation}
			}
			row := newRankedRow(base, g.Reach(base.GraphNodeID), now)
			rows = append(rows, row)
			certRows[strings.ToLower(c.Fingerprint)] = row
			if assigned, ok := assignmentByInventoryID["certificate/"+c.ID]; ok && !base.OwnerActive {
				row.assigned(assigned.SourceEventID, now)
			}
		}
		if len(page) < pageSize {
			break
		}
		after = page[len(page)-1].ID
	}

	identityPriorities, err := contextualIdentityPriorities(ctx, st, tenantID, g, now)
	if err != nil {
		return nil, nil, err
	}
	sshKeyPriorities, err := contextualSSHKeyPriorities(ctx, st, tenantID, g, now)
	if err != nil {
		return nil, nil, err
	}
	discoveryRows, err := contextualDiscoveryRows(ctx, st, tenantID, g, now, assignmentByInventoryID, certRows)
	if err != nil {
		return nil, nil, err
	}
	rows = append(rows, discoveryRows...)
	out := make([]ContextualPriority, 0, len(rows)+len(identityPriorities)+len(sshKeyPriorities))
	for _, row := range rows {
		out = append(out, row.priority)
	}
	out = append(out, identityPriorities...)
	out = append(out, sshKeyPriorities...)

	SortByContextualPriority(out)
	for i := range out {
		out[i].Rank = i + 1
	}
	return out, certificates, nil
}

// foundByScan reports whether a certificate is known only because a scan saw it, under a label
// that a person cannot give. Only then is it known whether an endpoint serves it: a certificate
// that a person recorded may be in service anywhere.
func foundByScan(source string) bool {
	return slices.ContainsFunc([]string{"discovery:", "host-adopted:", "cloud-", "cbom:"}, func(prefix string) bool {
		return strings.HasPrefix(source, prefix)
	})
}

func contextualIdentityPriorities(ctx context.Context, st *store.Store, tenantID string, g reacher, now time.Time) ([]ContextualPriority, error) {
	var out []ContextualPriority
	after := store.ZeroUUID
	for {
		page, err := st.ListIdentitiesPage(ctx, tenantID, after, pageSize)
		if err != nil {
			return nil, err
		}
		for _, it := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if it.Kind == store.KindX509Certificate {
				continue
			}
			base := scoreIdentity(g, it, now)
			out = append(out, contextualPriority(base, g.Reach(base.GraphNodeID), now))
		}
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

func contextualSSHKeyPriorities(ctx context.Context, st *store.Store, tenantID string, g reacher, now time.Time) ([]ContextualPriority, error) {
	var out []ContextualPriority
	after := store.ZeroUUID
	for {
		page, err := st.ListSSHKeysPage(ctx, tenantID, after, pageSize)
		if err != nil {
			return nil, err
		}
		for _, key := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			base := scoreSSHKey(g, key, now)
			out = append(out, contextualPriority(base, g.Reach(base.GraphNodeID), now))
		}
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// contextualDiscoveryRows ranks what discovery found. One certificate is one row, whatever
// number of places it was seen in: its record, when the inventory holds it, or else its
// first finding carries the row, and every other sighting adds a place to it.
func contextualDiscoveryRows(
	ctx context.Context,
	st *store.Store,
	tenantID string,
	g reacher,
	now time.Time,
	assignmentByInventoryID map[string]store.OwnershipAssignment,
	certRows map[string]*rankedRow,
) ([]*rankedRow, error) {
	var out []*rankedRow
	byFingerprint := map[string]*rankedRow{}
	after := store.ZeroUUID
	for {
		page, err := st.ListDiscoveryFindingsPage(ctx, tenantID, "", after, pageSize)
		if err != nil {
			return nil, err
		}
		absent, err := st.FilesystemAbsences(ctx, tenantID, findingIDs(page))
		if err != nil {
			return nil, err
		}
		superseded, err := st.SupersededSightings(ctx, tenantID, findingIDs(page))
		if err != nil {
			return nil, err
		}
		closed, err := st.ClosedSiteFingerprints(ctx, tenantID, findingFingerprints(page))
		if err != nil {
			return nil, err
		}
		for _, finding := range page {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			// Only open findings are risks of their own: a finding claimed as
			// managed, dismissed, remediated or accepted is answered elsewhere, and
			// one a newer complete scan no longer saw, or whose place holds something else now, is gone.
			if !absent[finding.ID].IsZero() || superseded[finding.ID] || !seenPlace(finding) || TrustedRootEntry(finding) {
				continue
			}
			assignment, assigned := assignmentByInventoryID["finding/"+finding.ID]
			fingerprint := strings.ToLower(finding.Fingerprint)
			if certificateFinding(finding) && fingerprint != "" {
				row := certRows[fingerprint]
				if row == nil {
					row = byFingerprint[fingerprint]
				}
				if row != nil {
					row.addPlace(finding, now)
					if assigned {
						row.assigned(assignment.SourceEventID, now)
					}
					continue
				}
			}
			if !openDiscoveryFinding(finding) {
				continue
			}
			base := scoreDiscoveryFinding(g, finding, now, assigned)
			// A file of a closed site is a chore. One that an endpoint still answers with is not.
			base.Facts.ClosedSite = closed[fingerprint] && !servedByEndpoint(finding)
			if assigned {
				base.EvidenceRefs = append(base.EvidenceRefs, "ownership.assignment:"+assignment.SourceEventID)
			}
			row := newRankedRow(base, g.Reach(base.GraphNodeID), now)
			out = append(out, row)
			if certificateFinding(finding) && fingerprint != "" {
				byFingerprint[fingerprint] = row
				row.addPlace(finding, now)
			}
		}
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// rankedRow is one credential's row while the places it was seen in are still being added.
type rankedRow struct {
	base     CredentialRisk
	impact   graph.Impact
	priority ContextualPriority
}

func newRankedRow(base CredentialRisk, impact graph.Impact, now time.Time) *rankedRow {
	row := &rankedRow{base: base, impact: impact}
	row.priority = contextualPriority(base, impact, now)
	return row
}

// addPlace adds one more place to a row. An endpoint that answers connections with the
// certificate puts it in service and leads the row's places.
func (r *rankedRow) addPlace(finding store.DiscoveryFinding, now time.Time) {
	place := firstNonEmptyRisk(finding.Ref, finding.Provenance)
	if slices.Contains(r.base.Facts.Places, place) {
		// The certificate's own record can name the endpoint before its finding says the
		// endpoint answers with it.
		if servedByEndpoint(finding) && !slices.Contains(r.base.Facts.Served, place) {
			r.base.Facts.Served = append(r.base.Facts.Served, place)
			r.base.Facts.OnlyFiles, r.base.Facts.ClosedSite = false, false
			r.priority = contextualPriority(r.base, r.impact, now)
		}
		return
	}
	if servedByEndpoint(finding) {
		r.base.Facts.ClosedSite = false
		r.base.Facts.Places = append([]string{place}, r.base.Facts.Places...)
		r.base.Facts.Served = append(r.base.Facts.Served, place)
		r.base.Facts.OnlyFiles = false
	} else {
		r.base.Facts.Places = append(r.base.Facts.Places, place)
	}
	r.priority = contextualPriority(r.base, r.impact, now)
}

// assigned makes an owner decision on the certificate, or on any finding of it, the
// owner of the whole row.
func (r *rankedRow) assigned(sourceEventID string, now time.Time) {
	if r.base.OwnerActive {
		return
	}
	r.base.OwnerActive, r.base.Components.Owner = true, 0
	r.base.EvidenceRefs = append(r.base.EvidenceRefs, "ownership.assignment:"+sourceEventID)
	r.priority = contextualPriority(r.base, r.impact, now)
}

// seenPlace is a finding that still counts as a place the credential is: not dismissed,
// remediated or closed because the place changed.
func seenPlace(finding store.DiscoveryFinding) bool {
	switch finding.TriageStatus {
	case "", "unmanaged", "investigating", "managed":
		return true
	default:
		return false
	}
}

// TrustedRootEntry is a finding that is only an entry of a trust store: a root that a host trusts is no
// credential of the tenant. One that the key rules distrust is a risk wherever it is trusted.
func TrustedRootEntry(finding store.DiscoveryFinding) bool {
	return finding.Kind == "trust-store" && keyposture.FromMetadata(metadataMap(finding.Metadata)).DistrustEntry == ""
}

// certificateFinding is a finding of one X.509 certificate seen in a place.
func certificateFinding(finding store.DiscoveryFinding) bool {
	return finding.Kind == "x509_certificate"
}

// servedByEndpoint tells whether a finding is a certificate that an endpoint answered a
// connection with.
func servedByEndpoint(finding store.DiscoveryFinding) bool {
	return strings.HasPrefix(finding.Provenance, "network-relay:") || strings.HasPrefix(finding.Provenance, "network:")
}

func certificateFingerprints(page []store.Certificate) []string {
	fingerprints := make([]string, 0, len(page))
	for _, c := range page {
		if c.Fingerprint != "" {
			fingerprints = append(fingerprints, strings.ToLower(c.Fingerprint))
		}
	}
	return fingerprints
}

// findingFingerprints names the certificates that a page of findings shows.
func findingFingerprints(page []store.DiscoveryFinding) []string {
	var fingerprints []string
	for _, finding := range page {
		if certificateFinding(finding) && finding.Fingerprint != "" {
			fingerprints = append(fingerprints, strings.ToLower(finding.Fingerprint))
		}
	}
	return fingerprints
}

func findingIDs(page []store.DiscoveryFinding) []string {
	ids := make([]string, 0, len(page))
	for _, finding := range page {
		ids = append(ids, finding.ID)
	}
	return ids
}

// openDiscoveryFinding is a finding nobody has answered yet: never triaged,
// unmanaged, or under investigation.
func openDiscoveryFinding(finding store.DiscoveryFinding) bool {
	switch finding.TriageStatus {
	case "", "unmanaged", "investigating":
		return true
	default:
		return false
	}
}

func scoreIdentity(g reacher, it store.Identity, now time.Time) CredentialRisk {
	meta := metadataMap(it.Attributes)
	nodeID := "id:" + it.ID
	exposure := credentialExposure(g, nodeID)
	kind := normalizeCredentialKind(string(it.Kind))
	priv := inferNHIPrivilege(kind, meta, exposure)
	sens := inferNHISensitivity(kind, meta)
	ownerActive := strings.TrimSpace(it.OwnerID) != "" && !metadataOwnerOrphaned(meta)
	notBefore := deref(it.NotBefore)
	if notBefore.IsZero() {
		notBefore = it.CreatedAt
	}
	lastRotated := metadataTime(meta, "last_rotated_at", "rotated_at", "last_rotation_at")
	if lastRotated.IsZero() {
		lastRotated = it.CreatedAt
	}
	sc := Compute(Signals{
		Now:         now,
		NotBefore:   notBefore,
		NotAfter:    deref(it.NotAfter),
		Exposure:    exposure,
		Privilege:   priv,
		LastRotated: lastRotated,
		OwnerActive: ownerActive,
		Sensitivity: sens,
	})
	return CredentialRisk{
		CredentialID: it.ID,
		Subject:      firstNonEmptyRisk(it.Name, it.ID),
		Kind:         kind,
		Privilege:    priv,
		Sensitivity:  sens,
		Exposure:     exposure,
		OwnerActive:  ownerActive,
		ExpiresAt:    deref(it.NotAfter),
		Score:        sc.Total,
		Components:   sc.Components,
		GraphNodeID:  nodeID,
		EvidenceRefs: []string{"identity:" + it.ID},
	}
}

func scoreSSHKey(g reacher, key store.SSHKey, now time.Time) CredentialRisk {
	nodeID := "ssh:" + key.ID
	exposure := credentialExposure(g, nodeID)
	priv := PrivilegeLow
	if key.StandingAccess || exposure >= 4 {
		priv = PrivilegeHigh
	} else if exposure > 0 {
		priv = PrivilegeStandard
	}
	sens := SensitivityLow
	if key.StandingAccess {
		sens = SensitivityHigh
	} else if exposure > 0 {
		sens = SensitivityMedium
	}
	sc := Compute(Signals{
		Now:         now,
		NotBefore:   key.CreatedAt,
		NotAfter:    time.Time{},
		Exposure:    exposure,
		Privilege:   priv,
		LastRotated: time.Time{},
		OwnerActive: !key.Orphaned,
		Sensitivity: sens,
	})
	return CredentialRisk{
		CredentialID: key.ID,
		Subject:      firstNonEmptyRisk(key.Comment, key.Fingerprint, key.ID),
		Kind:         "ssh_key",
		Privilege:    priv,
		Sensitivity:  sens,
		Exposure:     exposure,
		OwnerActive:  !key.Orphaned,
		Score:        sc.Total,
		Components:   sc.Components,
		GraphNodeID:  nodeID,
		EvidenceRefs: []string{"ssh_key:" + key.ID},
	}
}

func scoreDiscoveryFinding(g reacher, finding store.DiscoveryFinding, now time.Time, assetOwnerAssigned bool) CredentialRisk {
	meta := metadataMap(finding.Metadata)
	nodeID := "disc:" + finding.ID
	exposure := credentialExposure(g, nodeID)
	kind := discoveryCredentialKind(finding.Kind, meta)
	priv := inferNHIPrivilege(kind, meta, exposure)
	sens := inferNHISensitivity(kind, meta)
	// Asset-level assignment is the newest, most specific ownership decision.
	// Discovery metadata is historical evidence and must not keep saying
	// "orphaned" after an operator assigns this exact inventory row.
	ownerActive := assetOwnerAssigned || metadataOwnerActive(meta)
	notBefore := metadataTime(meta, "not_before", "issued_at", "created_at")
	if notBefore.IsZero() {
		notBefore = finding.DiscoveredAt
	}
	notAfter := metadataTime(meta, "not_after", "expires_at", "expiry")
	lastRotated := metadataTime(meta, "last_rotated_at", "rotated_at", "last_rotation_at")
	sc := Compute(Signals{
		Now:         now,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		Exposure:    exposure,
		Privilege:   priv,
		LastRotated: lastRotated,
		OwnerActive: ownerActive,
		Sensitivity: sens,
	})
	if finding.RiskScore > 0 {
		sc.Total = math.Max(sc.Total, clampScore(float64(finding.RiskScore)))
	}
	verdict := keyposture.FromMetadata(meta)
	return CredentialRisk{
		KeyFindings:  keyFindings(verdict),
		Facts:        Facts{Distrusted: verdict.DistrustEntry, DistrustWhy: verdict.DistrustReason, Reported: reportedRisk(finding), Locked: lockedKeyFile(finding.Kind, meta)},
		CredentialID: "discovery:" + finding.ID,
		Subject:      firstNonEmptyRisk(metadataString(meta, "display_name"), metadataString(meta, "principal"), finding.Ref, finding.Fingerprint, finding.ID),
		Kind:         kind,
		Privilege:    priv,
		Sensitivity:  sens,
		Exposure:     exposure,
		OwnerActive:  ownerActive,
		ExpiresAt:    notAfter,
		Score:        sc.Total,
		Components:   sc.Components,
		GraphNodeID:  nodeID,
		EvidenceRefs: []string{"discovery.finding:" + finding.ID},
	}
}

// lockedKeyFile is a private key file that needs its passphrase.
func lockedKeyFile(kind string, meta map[string]any) bool {
	return kind == "private_key" && metadataString(meta, "encrypted") == "true"
}

// reportedRisk is the risk a detector gave a finding whose kind the ladder does not judge
// itself. A certificate or a key file is judged from its dates, key and owner instead.
func reportedRisk(finding store.DiscoveryFinding) int {
	switch finding.Kind {
	case "x509_certificate", "private_key", "trust-store", "ssh_key":
		return 0
	default:
		return finding.RiskScore
	}
}

func contextualPriority(base CredentialRisk, impact graph.Impact, now time.Time) ContextualPriority {
	resourceBlast := len(impact.ByKind[graph.KindResource])
	workloadBlast := len(impact.ByKind[graph.KindWorkload])
	credentialBlast := len(impact.ByKind[graph.KindCredential])
	cryptoBlast := len(impact.ByKind[graph.KindCryptoAsset])
	weakCrypto := weakCryptoAssetCount(impact.ByKind[graph.KindCryptoAsset])
	totalBlast := len(impact.Affected)

	reasons := []string{}
	if len(base.KeyFindings) > 0 {
		reasons = append(reasons, "replace_key")
	}
	if totalBlast >= highBlastRadiusThreshold {
		reasons = append(reasons, "high_blast_radius")
	} else if resourceBlast > 0 {
		reasons = append(reasons, "resource_blast_radius")
	}
	if weakCrypto > 0 {
		reasons = append(reasons, "weak_crypto_context")
	}
	if base.Privilege >= PrivilegeHigh {
		reasons = append(reasons, "privileged_credential")
	}
	if !base.OwnerActive {
		reasons = append(reasons, "orphaned_owner")
	}
	if !base.ExpiresAt.IsZero() && base.ExpiresAt.Sub(now) <= 30*24*time.Hour && !base.Facts.Renewing {
		reasons = append(reasons, "near_expiry")
	}
	if base.Components.Rotation >= 0.75 {
		reasons = append(reasons, "stale_rotation")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "baseline_risk")
	}

	placed := ladderFacts(base)
	result := classify(ladderInput{
		now: now, expiresAt: base.ExpiresAt, ownerActive: base.OwnerActive, facts: placed,
		weakContext: weakCrypto, blast: totalBlast, privileged: base.Privilege >= PrivilegeHigh,
		staleRotate: base.Components.Rotation >= 0.75,
	})
	score := result.score
	evidenceRefs := append([]string(nil), base.EvidenceRefs...)
	if len(evidenceRefs) == 0 {
		evidenceRefs = append(evidenceRefs, "credential:"+base.CredentialID)
	}
	graphNodeID := base.GraphNodeID
	if graphNodeID == "" {
		graphNodeID = "cert:" + base.CredentialID
	}
	evidenceRefs = append(evidenceRefs, "graph:blast-radius:"+graphNodeID)
	if weakCrypto > 0 && impact.Node.ID != "" {
		evidenceRefs = append(evidenceRefs, fmt.Sprintf("cbom:weak-crypto-assets:%d", weakCrypto))
	}
	places := append([]string{}, base.Facts.Places...)

	return ContextualPriority{
		CredentialID:           base.CredentialID,
		Subject:                base.Subject,
		Kind:                   base.Kind,
		Severity:               contextualSeverity(score),
		ContextualScore:        score,
		BaseScore:              round1(base.Score),
		BlastRadius:            totalBlast,
		ResourceBlastRadius:    resourceBlast,
		WorkloadBlastRadius:    workloadBlast,
		CredentialBlastRadius:  credentialBlast,
		CryptoAssetBlastRadius: cryptoBlast,
		WeakCryptoContext:      weakCrypto,
		Privilege:              base.Privilege,
		Sensitivity:            base.Sensitivity,
		OwnerActive:            base.OwnerActive,
		ExpiresAt:              base.ExpiresAt,
		Components:             base.Components,
		KeyFindings:            base.KeyFindings,
		PriorityReasons:        reasons,
		EvidenceRefs:           evidenceRefs,
		RecommendedAction:      recommendedAction(base, score, totalBlast, weakCrypto),
		Reason:                 result.reason,
		Places:                 places,
	}
}

func recommendedAction(base CredentialRisk, score float64, blastRadius, weakCrypto int) string {
	if base.Facts.ClosedSite {
		return "Delete the certificate and key files of the closed site from the host."
	}
	return contextualAction(score, blastRadius, weakCrypto, base.OwnerActive, len(base.KeyFindings) > 0)
}

// ladderFacts is the credential's facts with its key verdict worded for the ladder.
func ladderFacts(base CredentialRisk) Facts {
	facts := base.Facts
	if reason := firstWeakReason(base.KeyFindings); reason != "" {
		facts.Weak, facts.WeakReason, facts.WeakCount = true, reason, strings.Count(reason, "; ")+1
	}
	return facts
}

func weakCryptoAssetCount(nodes []graph.Node) int {
	count := 0
	for _, n := range nodes {
		if n.Attrs["quantum_vulnerable"] == "true" || n.Attrs["out_of_policy"] == "true" || n.Attrs["strength"] == "weak" {
			count++
		}
	}
	return count
}

func contextualSeverity(score float64) string {
	switch {
	case score >= 85:
		return "critical"
	case score >= 70:
		return "high"
	case score >= 50:
		return "medium"
	default:
		return "low"
	}
}

func contextualAction(score float64, blastRadius, weakCrypto int, ownerActive, replaceKey bool) string {
	switch {
	case replaceKey:
		return "Replace this certificate with one on a new key before any scheduled rotation: the key itself is not safe to keep. Then check every known affected item."
	case score >= 85 || (blastRadius >= highBlastRadiusThreshold && weakCrypto > 0):
		return "Rotate and redeploy this credential before lower-impact work. Check every known affected item and replace outdated cryptography first."
	case !ownerActive:
		return "Assign an owner, then use the known affected-item list to decide whether to rotate or revoke."
	case blastRadius >= highBlastRadiusThreshold:
		return "Schedule this rotation first, then verify every known affected item after deployment."
	default:
		return "Keep this in the normal rotation order and attach the evidence to the work item."
	}
}

func round1(v float64) float64 { return math.Round(v*10) / 10 }

func clampScore(v float64) float64 {
	switch {
	case v < 0:
		return 0
	case v > 100:
		return 100
	default:
		return v
	}
}

func metadataMap(raw json.RawMessage) map[string]any {
	var out map[string]any
	if len(raw) == 0 {
		return map[string]any{}
	}
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

func metadataString(meta map[string]any, key string) string {
	v, ok := meta[key]
	if !ok {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case fmt.Stringer:
		return strings.TrimSpace(t.String())
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func metadataStrings(meta map[string]any, keys ...string) []string {
	var out []string
	for _, key := range keys {
		v, ok := meta[key]
		if !ok {
			continue
		}
		switch t := v.(type) {
		case []any:
			for _, item := range t {
				if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
					out = append(out, s)
				}
			}
		case []string:
			for _, item := range t {
				if s := strings.TrimSpace(item); s != "" {
					out = append(out, s)
				}
			}
		case string:
			for _, item := range strings.Split(t, ",") {
				if s := strings.TrimSpace(item); s != "" {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func metadataTime(meta map[string]any, keys ...string) time.Time {
	for _, key := range keys {
		raw := metadataString(meta, key)
		if raw == "" {
			continue
		}
		if ts, err := time.Parse(time.RFC3339, raw); err == nil {
			return ts
		}
	}
	return time.Time{}
}

func metadataOwnerActive(meta map[string]any) bool {
	if metadataOwnerOrphaned(meta) {
		return false
	}
	for _, key := range []string{"owner_id", "owner", "owner_ref", "team", "service_owner"} {
		if metadataString(meta, key) != "" {
			return true
		}
	}
	return false
}

func metadataOwnerOrphaned(meta map[string]any) bool {
	state := strings.ToLower(firstNonEmptyRisk(metadataString(meta, "owner_status"), metadataString(meta, "ownership_status")))
	return state == "orphaned" || state == "unowned" || state == "inactive" || state == "missing"
}

func inferNHIPrivilege(kind string, meta map[string]any, exposure int) PrivilegeClass {
	for _, signal := range append([]string{metadataString(meta, "privilege"), metadataString(meta, "access_level"), metadataString(meta, "severity")}, metadataStrings(meta, "granted_scopes", "scopes", "permissions", "roles")...) {
		s := strings.ToLower(signal)
		switch {
		case strings.Contains(s, "root"), strings.Contains(s, "admin"), strings.Contains(s, "owner"), strings.Contains(s, "*"):
			return PrivilegeCritical
		case strings.Contains(s, "write"), strings.Contains(s, "deploy"), strings.Contains(s, "workflow"), strings.Contains(s, "privileged"):
			return PrivilegeHigh
		case strings.Contains(s, "read"), strings.Contains(s, "viewer"):
			return PrivilegeStandard
		}
	}
	switch {
	case exposure >= 8:
		return PrivilegeHigh
	case exposure >= 2:
		return PrivilegeStandard
	}
	switch normalizeCredentialKind(kind) {
	case "api_key", "token", "personal_access_token", "oauth_app", "service_account", "iam_role", "secret", "workload_identity":
		return PrivilegeStandard
	default:
		return PrivilegeLow
	}
}

func inferNHISensitivity(kind string, meta map[string]any) Sensitivity {
	switch strings.ToLower(metadataString(meta, "sensitivity")) {
	case "restricted", "confidential", "critical", "high":
		return SensitivityHigh
	case "internal", "medium":
		return SensitivityMedium
	case "public", "low":
		return SensitivityLow
	}
	switch normalizeCredentialKind(kind) {
	case "secret", "api_key", "token", "personal_access_token", "oauth_app":
		return SensitivityHigh
	case "service_account", "iam_role", "workload_identity", "ssh_key":
		return SensitivityMedium
	default:
		return SensitivityLow
	}
}

func discoveryCredentialKind(kind string, meta map[string]any) string {
	if strings.TrimSpace(kind) == "non_human_identity" {
		return normalizeCredentialKind(metadataString(meta, "credential_kind"))
	}
	if metaKind := metadataString(meta, "credential_kind"); metaKind != "" {
		return normalizeCredentialKind(metaKind)
	}
	switch normalizeCredentialKind(kind) {
	case "cloud_secret", "secret_store":
		return "secret"
	case "cloud_certificate", "ct_log":
		return "certificate"
	case "oauth_grant":
		return "oauth_app"
	default:
		return normalizeCredentialKind(kind)
	}
}

func normalizeCredentialKind(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	k = strings.ReplaceAll(k, "-", "_")
	switch k {
	case "", "unknown":
		return "credential"
	case "x509", "x509_certificate", "tls_certificate", "certificate":
		return "certificate"
	case "ssh_certificate", "ssh_key":
		return "ssh_key"
	case "pat", "personal_access_token":
		return "personal_access_token"
	default:
		return k
	}
}

func firstNonEmptyRisk(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// SortByContextualPriority orders priorities by contextual score descending,
// then by blast radius and credential id for deterministic API responses.
func SortByContextualPriority(ps []ContextualPriority) {
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].ContextualScore != ps[j].ContextualScore {
			return ps[i].ContextualScore > ps[j].ContextualScore
		}
		if ps[i].BlastRadius != ps[j].BlastRadius {
			return ps[i].BlastRadius > ps[j].BlastRadius
		}
		return ps[i].CredentialID < ps[j].CredentialID
	})
}
