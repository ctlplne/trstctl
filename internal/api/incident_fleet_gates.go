// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/servedstatus"
	"trstctl.com/trstctl/internal/store"
)

// The two run-level gates that stayed not_evaluated because nothing computed
// them (A20, A21). Both are derived at read time from evidence the control
// plane holds, under the same two rules as the replacement-deployment gate:
// failure dominates, and absence beats success. Neither overwrites a gate an
// operator asserted.
const (
	fleetGraphEnumerationGateName      = "graph enumeration"
	fleetRevocationPublicationGateName = "revocation publication"
)

// fleetEnumerationOutcome is the completeness oracle for the graph enumeration
// gate: the live store is re-read for every identity that still holds an
// active certificate signed by the compromised CA, and each one must be in the
// run's affected set. Anything the plan missed, or anything issued under the
// compromised CA after the plan, shows up as missing.
type fleetEnumerationOutcome struct {
	Evaluated bool
	Live      int
	Missing   []string
}

// fleetGraphEnumerationVerdict maps the oracle onto the gate vocabulary.
func fleetGraphEnumerationVerdict(o fleetEnumerationOutcome) string {
	switch {
	case !o.Evaluated:
		return servedstatus.FleetGateNotEvaluated
	case len(o.Missing) > 0:
		return servedstatus.FleetGateFailed
	default:
		return servedstatus.FleetGatePassed
	}
}

// fleetRevocationPublicationOutcome is R1's freshness signal narrowed to the
// compromised issuer: every revocation-health observation whose issuer is the
// compromised CA, and whether a fresh one postdates the run's revocations.
type fleetRevocationPublicationOutcome struct {
	Evaluated   bool
	Fresh       int
	Expiring    int
	Stale       int
	Unreachable int
	// Current is true when at least one fresh or expiring observation carries a
	// thisUpdate at or after the watermark, so the published artifact can
	// contain the run's predecessor revocations.
	Current bool
}

// fleetRevocationPublicationVerdict: a stale or unreachable endpoint fails the
// gate however many others are fresh; no observation at all, or only
// observations that predate the revocations, keeps it unevaluated.
func fleetRevocationPublicationVerdict(o fleetRevocationPublicationOutcome) string {
	switch {
	case !o.Evaluated:
		return servedstatus.FleetGateNotEvaluated
	case o.Stale > 0 || o.Unreachable > 0:
		return servedstatus.FleetGateFailed
	case !o.Current:
		return servedstatus.FleetGateNotEvaluated
	default:
		return servedstatus.FleetGatePassed
	}
}

// evaluateFleetComputedGate writes a computed verdict into the named gate. A
// gate an operator asserted is left alone; a gate the run never carried is
// appended, so every run reports the computed gates rather than only the ones
// its creator happened to name.
func evaluateFleetComputedGate(gates []store.FleetReissuanceHealthGate, operatorAsserted map[string]bool, name, verdict string) []store.FleetReissuanceHealthGate {
	key := strings.ToLower(strings.TrimSpace(name))
	for i, gate := range gates {
		if strings.ToLower(strings.TrimSpace(gate.Name)) != key {
			continue
		}
		if operatorAsserted[key] {
			return gates
		}
		gates[i].Status = verdict
		return gates
	}
	return append(gates, store.FleetReissuanceHealthGate{Name: name, Status: verdict})
}

// maxFleetEnumerationIdentities bounds the identities one read of a run
// walks to re-enumerate the issuer's estate.
const maxFleetEnumerationIdentities = 5000

// fleetEnumerationOracle re-enumerates the compromised issuer's live leaves.
func (a *API) fleetEnumerationOracle(ctx context.Context, tenantID, issuerID string, affected []string) fleetEnumerationOutcome {
	if a.store == nil || strings.TrimSpace(issuerID) == "" {
		return fleetEnumerationOutcome{}
	}
	if ca, own, err := a.compromisedAuthority(ctx, tenantID, issuerID); err != nil {
		return fleetEnumerationOutcome{}
	} else if own {
		return a.fleetAuthorityEnumeration(ctx, tenantID, ca, affected)
	}
	issuer, err := a.store.GetIssuer(ctx, tenantID, issuerID)
	if err != nil || issuer.Kind != store.IssuerX509CA || len(issuer.Chain) == 0 {
		return fleetEnumerationOutcome{}
	}
	caDER, err := certinfo.LeafDER([]byte(issuer.Chain[0]))
	if err != nil {
		return fleetEnumerationOutcome{}
	}
	candidates, err := a.store.ListRevocableIdentitiesByIssuer(ctx, tenantID, issuerID)
	if err != nil {
		return fleetEnumerationOutcome{}
	}
	if len(candidates) > maxFleetEnumerationIdentities {
		// C0332: past the cap the read does not walk the estate; the gate
		// reports not evaluated rather than proving completeness.
		return fleetEnumerationOutcome{}
	}
	// One set-based read of every candidate's active certificates, not a
	// transaction per identity (C0332). Hitting the row cap means the read is
	// incomplete, so the gate reports not evaluated.
	const maxCerts = maxFleetEnumerationIdentities * 4
	certs, err := a.store.ListActiveIssuedCertificatesForIssuerIdentities(ctx, tenantID, issuerID, maxCerts)
	if err != nil || len(certs) >= maxCerts {
		return fleetEnumerationOutcome{}
	}
	type owned struct{ owner, name string }
	byIdentity := make(map[owned][]store.Certificate, len(candidates))
	for _, cert := range certs {
		if cert.OwnerID == nil {
			continue
		}
		for _, san := range cert.SANs {
			key := owned{*cert.OwnerID, san}
			byIdentity[key] = append(byIdentity[key], cert)
		}
	}
	covered := make(map[string]bool, len(affected))
	for _, id := range affected {
		covered[id] = true
	}
	out := fleetEnumerationOutcome{Evaluated: true}
	for _, identity := range candidates {
		if ctx.Err() != nil {
			return fleetEnumerationOutcome{} // the read deadline passed: not evaluated
		}
		active := byIdentity[owned{identity.OwnerID, identity.Name}]
		live := false
		for _, cert := range active {
			if crypto.VerifyLeafSignedByCA(cert.CertificateDER, caDER) == nil {
				live = true
				break
			}
		}
		if !live {
			continue
		}
		out.Live++
		if !covered[identity.ID] {
			out.Missing = append(out.Missing, identity.ID)
		}
	}
	sort.Strings(out.Missing)
	return out
}

// fleetRevocationPublicationOracle reads the compromised issuer's revocation
// endpoint observations. The watermark is the run's last state change once it
// has revoked predecessors: a published artifact older than that cannot carry
// those revocations yet.
func (a *API) fleetRevocationPublicationOracle(ctx context.Context, tenantID, issuerID string, revoked []string, watermark time.Time) fleetRevocationPublicationOutcome {
	if a.store == nil || strings.TrimSpace(issuerID) == "" {
		return fleetRevocationPublicationOutcome{}
	}
	caDER := a.compromisedCADER(ctx, tenantID, issuerID)
	if len(caDER) == 0 {
		return fleetRevocationPublicationOutcome{}
	}
	info, err := certinfo.Inspect(caDER)
	if err != nil {
		return fleetRevocationPublicationOutcome{}
	}
	rows, err := a.store.ListRevocationEndpointHealth(ctx, tenantID, 500)
	if err != nil {
		return fleetRevocationPublicationOutcome{}
	}
	return fleetRevocationPublicationFromRows(rows, info.SHA256Fingerprint, len(revoked) > 0, watermark)
}

// fleetAuthorityEnumeration counts the services that still serve a certificate of an own
// CA or of a CA below it, and names the movable ones that the run leaves out.
func (a *API) fleetAuthorityEnumeration(ctx context.Context, tenantID string, ca compromisedCA, affected []string) fleetEnumerationOutcome {
	estate, err := a.compromiseEstate(ctx, tenantID, ca)
	if err != nil {
		return fleetEnumerationOutcome{}
	}
	out := fleetEnumerationOutcome{Evaluated: true, Live: estate.Counts.Sites}
	// A full run leaves the rest for the next one by design, so they are not missing from it.
	if len(affected) >= maxFleetRunSites {
		return out
	}
	for _, site := range estate.Sites {
		if site.Movable && !slices.Contains(affected, site.IdentityID) && len(out.Missing) < maxFleetRunSites {
			out.Missing = append(out.Missing, site.IdentityID)
		}
	}
	return out
}

// fleetRevocationPublicationFromRows is the pure half of the oracle.
func fleetRevocationPublicationFromRows(rows []store.RevocationEndpointHealth, issuerFingerprint string, revokedAny bool, watermark time.Time) fleetRevocationPublicationOutcome {
	var out fleetRevocationPublicationOutcome
	for _, row := range rows {
		if !strings.EqualFold(strings.TrimSpace(row.IssuerFingerprint), strings.TrimSpace(issuerFingerprint)) {
			continue
		}
		out.Evaluated = true
		switch strings.ToLower(strings.TrimSpace(row.Status)) {
		case "fresh":
			out.Fresh++
		case "expiring":
			out.Expiring++
		case "stale":
			out.Stale++
		default:
			out.Unreachable++
			continue
		}
		if revokedAny && row.ThisUpdate != nil && !row.ThisUpdate.Before(watermark) && (strings.EqualFold(row.Status, "fresh") || strings.EqualFold(row.Status, "expiring")) {
			out.Current = true
		}
	}
	return out
}
