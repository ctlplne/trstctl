// SPDX-License-Identifier: BUSL-1.1

package api

// The compromise of one of the tenant's own CAs, on the fleet re-issuance of
// incident_fleet_reissuance.go: which certificates it and the CAs below it signed, which
// services serve them, which hosts trust it, the groups that move them to another CA, and
// the steps a person takes on the run that the ordinary CA migration engine does not have.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// maxFleetRunSites is how many services one run carries. Every step of a run records the
	// whole run as one event, which the event log takes up to 1 MiB. The services that are
	// left stay on the list, and the next run offers them.
	maxFleetRunSites = 100
	// fleetListPage is how many sites, certificates or hosts one preview lists.
	fleetListPage        = 200
	signedCertificatePag = 1000
	// A member whose host trusts the new CA already writes no trust file, but a run
	// names a path for every host member.
	unusedTrustAnchorPath = "/etc/trstctl/trust/not-written"

	groupByHost  = "host"
	groupByOwner = "owner"
)

// compromisedCA is one of the tenant's own authorities with every authority below it.
type compromisedCA struct {
	authority store.CAAuthority
	below     []store.CAAuthority
	ids       []string
	der       map[string][]byte
}

// signer names the authority of the set whose signature the certificate carries.
func (c compromisedCA) signer(leafDER []byte) (string, bool) {
	for _, id := range c.ids {
		if crypto.VerifyLeafSignedByCA(leafDER, c.der[id]) == nil {
			return id, true
		}
	}
	return "", false
}

// compromisedAuthority reads an authority of the tenant's hierarchy and the ones below it.
// found is false when the ID names none, so that a registered issuer can be tried.
func (a *API) compromisedAuthority(ctx context.Context, tenantID, id string) (compromisedCA, bool, error) {
	authorities, err := a.store.ListCAAuthorities(ctx, tenantID)
	if err != nil {
		return compromisedCA{}, false, err
	}
	out := compromisedCA{der: map[string][]byte{}}
	i := slices.IndexFunc(authorities, func(c store.CAAuthority) bool { return c.ID == id })
	if i < 0 {
		return out, false, nil
	}
	out.authority = authorities[i]
	queue := []store.CAAuthority{out.authority}
	for len(queue) > 0 {
		next := queue[0]
		queue = queue[1:]
		if slices.Contains(out.ids, next.ID) {
			continue
		}
		der, err := certinfo.LeafDER([]byte(next.CertificatePEM))
		if err != nil {
			return out, false, errStatus(http.StatusConflict, "CA "+next.CommonName+" has no readable certificate")
		}
		out.ids, out.der[next.ID] = append(out.ids, next.ID), der
		if next.ID != id {
			out.below = append(out.below, next)
		}
		for _, child := range authorities {
			if child.ParentID != nil && *child.ParentID == next.ID {
				queue = append(queue, child)
			}
		}
	}
	return out, true, nil
}

// compromisedCADER is the certificate of the compromised CA, an own authority or a
// registered issuer. It is empty when neither is found.
func (a *API) compromisedCADER(ctx context.Context, tenantID, id string) []byte {
	if ca, found, err := a.compromisedAuthority(ctx, tenantID, id); err == nil && found {
		return ca.der[id]
	}
	issuer, err := a.store.GetIssuer(ctx, tenantID, id)
	if err != nil || len(issuer.Chain) == 0 {
		return nil
	}
	der, err := certinfo.LeafDER([]byte(issuer.Chain[0]))
	if err != nil {
		return nil
	}
	return der
}

type fleetCAReference struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

func fleetCARef(c store.CAAuthority) fleetCAReference {
	return fleetCAReference{ID: c.ID, Name: c.CommonName, Status: c.Status}
}

// fleetCompromiseSite is one service that serves a certificate of the compromised CA.
type fleetCompromiseSite struct {
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	OwnerID    string `json:"owner_id"`
	OwnerName  string `json:"owner_name"`
	AgentID    string `json:"agent_id,omitempty"`
	HostName   string `json:"host_name,omitempty"`
	Service    string `json:"service"`
	Serial     string `json:"serial"`
	CAName     string `json:"ca_name"`
	Movable    bool   `json:"movable"`
	Reason     string `json:"reason,omitempty"`
}

// fleetUnmovableCertificate is a certificate of the compromised CA that no run can move,
// with what a person does about it.
type fleetUnmovableCertificate struct {
	CertificateID string   `json:"certificate_id"`
	Names         []string `json:"names"`
	Serial        string   `json:"serial"`
	CAName        string   `json:"ca_name"`
	Where         string   `json:"where,omitempty"`
	Action        string   `json:"action"`
}

type fleetCompromiseEstate struct {
	// Sites lists the movable ones first, then by name; Unmovable lists by certificate ID.
	Sites      []fleetCompromiseSite
	Unmovable  []fleetUnmovableCertificate
	TrustHosts []string
	Counts     fleetCompromiseCounts
	// signers names, by certificate fingerprint, the authority that signed it.
	signers map[string]string
}

// fleetCompromiseCounts are the full numbers, however many of each a page lists.
type fleetCompromiseCounts struct {
	Certificates int `json:"certificates"`
	Sites        int `json:"sites"`
	MovableSites int `json:"movable_sites"`
	Hosts        int `json:"hosts"`
	TrustingHost int `json:"trusting_hosts"`
	Unmovable    int `json:"unmovable_certificates"`
}

// compromiseEstate finds the certificates by the authority that signed them, from the
// issuance ledgers and the signature, never by a name, and then who serves them.
func (a *API) compromiseEstate(ctx context.Context, tenantID string, ca compromisedCA) (fleetCompromiseEstate, error) {
	out := fleetCompromiseEstate{Sites: []fleetCompromiseSite{}, Unmovable: []fleetUnmovableCertificate{},
		TrustHosts: []string{}, signers: map[string]string{}}
	caNames := map[string]string{ca.authority.ID: ca.authority.CommonName}
	for _, c := range ca.below {
		caNames[c.ID] = c.CommonName
	}
	var leaves []store.SignedCertificate
	var fingerprints []string
	for after := ""; ; {
		page, err := a.store.SignedLiveCertificatesPage(ctx, tenantID, ca.ids, after, signedCertificatePag)
		if err != nil {
			return out, err
		}
		for _, cert := range page {
			after = cert.ID
			info, err := certinfo.Inspect(cert.DER)
			if err != nil || info.IsCA {
				continue
			}
			caID, ok := ca.signer(cert.DER)
			if !ok {
				continue
			}
			cert.DER = nil
			out.signers[cert.Fingerprint] = caID
			leaves, fingerprints = append(leaves, cert), append(fingerprints, cert.Fingerprint)
		}
		if len(page) < signedCertificatePag {
			break
		}
	}
	serving, err := a.store.SitesServing(ctx, tenantID, fingerprints)
	if err != nil {
		return out, err
	}
	serials := make(map[string]string, len(leaves))
	for _, cert := range leaves {
		serials[cert.Fingerprint] = cert.Serial
	}
	served, hosts := map[string]bool{}, map[string]bool{}
	namesOwners := applicationSectionAllowed(ctx, tenantID, authz.OwnersRead)
	for _, v := range serving {
		served[v.Fingerprint] = true
		if !namesOwners {
			v.OwnerName = ""
		}
		site := describeCompromiseSite(v)
		site.Serial, site.CAName = serials[v.Fingerprint], caNames[out.signers[v.Fingerprint]]
		if site.Movable {
			out.Counts.MovableSites++
		}
		if site.HostName != "" {
			hosts[site.AgentID] = true
		}
		out.Sites = append(out.Sites, site)
	}
	sort.Slice(out.Sites, func(i, j int) bool {
		a, b := out.Sites[i], out.Sites[j]
		if a.Movable != b.Movable {
			return a.Movable
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.IdentityID < b.IdentityID
	})
	for _, cert := range leaves {
		if served[cert.Fingerprint] {
			continue
		}
		row := fleetUnmovableCertificate{CertificateID: cert.ID, Names: cert.SANs, Serial: cert.Serial,
			CAName: caNames[out.signers[cert.Fingerprint]], Where: cert.Location}
		if row.Names == nil {
			row.Names = []string{}
		}
		if row.Where != "" {
			row.Action = "A scan found it, and no destination manages it. Move it with Move certificates, or install a certificate from the new CA there by hand."
		} else {
			row.Action = "No destination holds it. Issue a certificate from the new CA where this one is used; revoking the old CA ends this one."
		}
		out.Unmovable = append(out.Unmovable, row)
	}
	if out.TrustHosts, err = a.hostsTrusting(ctx, tenantID, ca); err != nil {
		return out, err
	}
	if out.TrustHosts == nil {
		out.TrustHosts = []string{}
	}
	out.Counts.Certificates, out.Counts.Sites, out.Counts.Hosts = len(leaves), len(out.Sites), len(hosts)
	out.Counts.TrustingHost, out.Counts.Unmovable = len(out.TrustHosts), len(out.Unmovable)
	return out, nil
}

// describeCompromiseSite says where a site is and, if it cannot move, what to do first.
func describeCompromiseSite(v store.ServedSite) fleetCompromiseSite {
	site := fleetCompromiseSite{IdentityID: v.IdentityID, Name: v.Name, OwnerID: v.OwnerID, OwnerName: v.OwnerName,
		Service: v.TargetName, HostName: v.AgentName}
	if v.TargetFound {
		site.AgentID = targetRequiredAgent(v.TargetConfig)
	}
	vantage, _ := connector.EffectiveTargetVantage(v.TargetType, v.TargetConfig)
	switch {
	case !v.TargetFound:
		site.Reason = "Its destination no longer exists. Set up a destination, then move it."
	case !v.TargetEnabled:
		site.Reason = "Its destination is turned off. Turn it on, then move it."
	case v.Status != string(orchestrator.StateDeployed):
		site.Reason = "Its certificate is " + v.Status + ", not deployed. Finish that work, then move it."
	case custody.TargetExecutorIsAgent(v.TargetConfig) && site.HostName == "":
		site.Reason = "The agent of its destination was removed. Enroll an agent on that host and assign the destination to it."
	case vantage != connector.VantageHostAgent || !relay.ExecutesOnHost(v.TargetType) || !custody.TargetExecutorIsAgent(v.TargetConfig):
		site.Reason = "No host agent installs this certificate, so a compromise run cannot move it. Move it with a CA migration."
	default:
		site.Movable = true
	}
	return site
}

// hostsTrusting names the hosts whose last inventory shows a certificate of the compromised
// CA in their system trust store.
func (a *API) hostsTrusting(ctx context.Context, tenantID string, ca compromisedCA) ([]string, error) {
	fingerprints, err := ca.fingerprints()
	if err != nil {
		return nil, err
	}
	files, err := a.store.TrustStoresHolding(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, file := range files {
		if !slices.Contains(out, file.HostName) {
			out = append(out, file.HostName)
		}
	}
	return out, nil
}

// fingerprints are the certificates of the compromised CA and the CAs below it.
func (c compromisedCA) fingerprints() ([]string, error) {
	out := make([]string, 0, len(c.ids))
	for _, id := range c.ids {
		info, err := certinfo.Inspect(c.der[id])
		if err != nil {
			return nil, err
		}
		out = append(out, cleanMigrationFingerprint(info.SHA256Fingerprint))
	}
	return out, nil
}

// pageAfter returns the part of an ordered list that follows the entry with the key, and
// the key to ask for the part after it.
func pageAfter[T any](items []T, after string, key func(T) string) ([]T, string) {
	if after != "" {
		if i := slices.IndexFunc(items, func(item T) bool { return key(item) == after }); i >= 0 {
			items = items[i+1:]
		}
	}
	if len(items) <= fleetListPage {
		return items, ""
	}
	return items[:fleetListPage], key(items[fleetListPage-1])
}

// targetRequiredAgent is the enrolled agent that a destination names, if it names one.
func targetRequiredAgent(config []byte) string {
	var assignment struct {
		RequiredAgentID string `json:"required_agent_id"`
	}
	if json.Unmarshal(config, &assignment) != nil {
		return ""
	}
	return strings.TrimSpace(assignment.RequiredAgentID)
}

// proposeFleetGroups makes the groups a person starts from: one site, then one group for
// each host or owner. Every later group waits for a confirmation when asked.
func proposeFleetGroups(sites []fleetCompromiseSite, groupBy string, first []string, confirm bool) []migrationStartWave {
	var movable []fleetCompromiseSite
	for _, site := range sites {
		if site.Movable {
			movable = append(movable, site)
		}
	}
	if len(movable) == 0 {
		return nil
	}
	if len(first) == 0 {
		first = []string{movable[0].IdentityID}
	}
	// One run carries a bounded number of services: the chosen first ones, then the rest in
	// their listed order.
	sort.SliceStable(movable, func(i, j int) bool {
		return slices.Contains(first, movable[i].IdentityID) && !slices.Contains(first, movable[j].IdentityID)
	})
	movable = movable[:min(len(movable), maxFleetRunSites)]
	waves := []migrationStartWave{{ID: "first", Ordinal: 1}}
	index := map[string]int{}
	for _, site := range movable {
		member := migrationStartMember{IdentityID: site.IdentityID, AgentID: site.AgentID}
		if slices.Contains(first, site.IdentityID) {
			waves[0].Members = append(waves[0].Members, member)
			continue
		}
		key := "host " + site.HostName
		if groupBy == groupByOwner {
			// Without the right to read owners a group carries the record's ID.
			key = "owner " + cmp.Or(site.OwnerName, site.OwnerID)
		}
		i, ok := index[key]
		if !ok {
			i = len(waves)
			index[key] = i
			waves = append(waves, migrationStartWave{ID: key, Ordinal: i + 1, Confirm: confirm})
		}
		waves[i].Members = append(waves[i].Members, member)
	}
	if len(waves[0].Members) == 0 {
		waves = waves[1:]
	}
	return waves
}

// prepareAuthorityReissuance builds the run that moves the services of an own CA to another
// one. No trust relationship is asked for: a host that trusts the new CA's root already gets
// nothing new, and any other host gets the root first, as in every CA migration. No
// predecessor is revoked until a person asks, so that a site or a group can go back.
func (a *API) prepareAuthorityReissuance(ctx context.Context, tenantID, idempotencyKey string, req fleetReissuanceRequest,
	ca compromisedCA, plan *fleetReissuancePreparation) error {
	plan.Compromised = &fleetCAReference{ID: ca.authority.ID, Name: ca.authority.CommonName, Status: ca.authority.Status}
	plan.AuthoritiesBelow = []fleetCAReference{}
	for _, c := range ca.below {
		plan.AuthoritiesBelow = append(plan.AuthoritiesBelow, fleetCARef(c))
	}
	estate, err := a.compromiseEstate(ctx, tenantID, ca)
	if err != nil {
		return err
	}
	counts := estate.Counts
	plan.Counts = &counts
	plan.Sites, plan.NextSitesAfter = pageAfter(estate.Sites, req.SitesAfter, func(v fleetCompromiseSite) string { return v.IdentityID })
	plan.Unmovable, plan.NextUnmovableAfter = pageAfter(estate.Unmovable, req.UnmovableAfter, func(v fleetUnmovableCertificate) string { return v.CertificateID })
	plan.TrustingHosts, plan.NextTrustingAfter = pageAfter(estate.TrustHosts, req.TrustingAfter, func(v string) string { return v })
	if slices.Contains(ca.ids, req.ReplacementAuthorityID) {
		return errStatus(http.StatusConflict, "the replacement CA is the compromised CA or one below it; choose another CA")
	}
	switch req.GroupBy {
	case "", groupByHost, groupByOwner:
	default:
		return errStatus(http.StatusBadRequest, "group_by is host or owner")
	}
	waves := req.Cohorts
	if len(waves) == 0 {
		waves = proposeFleetGroups(estate.Sites, req.GroupBy, req.FirstIdentityIDs, req.ConfirmGroups)
	}
	if len(waves) == 0 {
		return errStatus(http.StatusConflict, "no service that serves a certificate of this CA can be moved from here; read the list of sites and certificates")
	}
	sites := map[string]fleetCompromiseSite{}
	for _, site := range estate.Sites {
		sites[site.IdentityID] = site
	}
	members := 0
	for _, wave := range waves {
		members += len(wave.Members)
	}
	if members > maxFleetRunSites {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("one run carries %d services; leave the rest for the next run", maxFleetRunSites))
	}
	plan.SitesLeft = counts.MovableSites - members
	waves = slices.Clone(waves)
	for wi := range waves {
		waves[wi].Members = slices.Clone(waves[wi].Members)
		for mi := range waves[wi].Members {
			member := &waves[wi].Members[mi]
			site, ok := sites[strings.TrimSpace(member.IdentityID)]
			if !ok || !site.Movable {
				return errStatus(http.StatusConflict, "identity "+member.IdentityID+" serves no certificate of this CA that can be moved from here")
			}
			if member.AgentID == "" {
				member.AgentID = site.AgentID
			}
			if member.TrustAnchorPath == "" {
				member.TrustAnchorPath = strings.TrimSpace(req.TrustAnchorPath)
			}
			if member.TrustAnchorPath == "" && member.AgentID != "" {
				member.TrustAnchorPath = unusedTrustAnchorPath
			}
			plan.AffectedIdentityIDs = append(plan.AffectedIdentityIDs, site.IdentityID)
		}
	}
	plan.Cohorts = waves
	var gated []migrationGatedMember
	plan.Run, gated, err = a.buildMigrationRun(ctx, tenantID, idempotencyKey, migrationStartRequest{
		PlanID: "incident:" + ca.authority.ID, NewAuthorityID: req.ReplacementAuthorityID, Waves: waves})
	if err != nil {
		return errStatusFrom(http.StatusBadRequest, err)
	}
	if len(gated) > 0 {
		return errStatus(http.StatusConflict, "identity "+gated[0].IdentityID+" issues under a certificate profile that needs an approval, and a compromise response cannot carry one yet")
	}
	hosts, hostIDs := []string{}, []string{}
	for wi := range plan.Run.Waves {
		for mi := range plan.Run.Waves[wi].Members {
			member := &plan.Run.Waves[wi].Members[mi]
			site := sites[member.IdentityID]
			if member.Binding.HasTrustStage() && member.Binding.TrustAnchorPath == unusedTrustAnchorPath {
				return errStatus(http.StatusBadRequest, "the host of "+site.Name+" does not trust the new CA's root yet; give trust_anchor_path, a file for it under the agent's allowed folder")
			}
			caID, ok := estate.signers[member.Binding.PredecessorFingerprint]
			if !ok {
				return errStatusFrom(http.StatusConflict, errIncidentPredecessorIssuerMismatch)
			}
			if err := a.bindIncidentMember(ctx, tenantID, caID, member); err != nil {
				return errStatusFrom(http.StatusBadRequest, err)
			}
			if site.HostName != "" && !slices.Contains(hostIDs, site.AgentID) {
				hostIDs, hosts = append(hostIDs, site.AgentID), append(hosts, site.HostName)
			}
		}
	}
	if len(hosts) == 0 {
		return errStatus(http.StatusConflict, "no chosen service runs on a host with an agent")
	}
	plan.ExactTrustStoreIDs, plan.ExactTrustHosts = hostIDs, hosts
	plan.Run.Incident = &migration.IncidentPlan{Mode: req.Mode, CompromisedIssuerID: ca.authority.ID,
		ReplacementAuthorityID: req.ReplacementAuthorityID, ExactTrustStoreIDs: hostIDs, ExactTrustHosts: hosts,
		AffectedIdentityIDs: plan.AffectedIdentityIDs, RevocationOnCommand: true}
	if err := migration.ValidateExecutableRunForStart(plan.Run); err != nil {
		return errStatusFrom(http.StatusBadRequest, err)
	}
	if plan.HostTrust, plan.NewRootPEM, err = a.hostTrust(ctx, tenantID, ca, plan.Run); err != nil {
		return err
	}
	return requireTrustedHosts(plan.HostTrust, req.AcceptUntrustedHostsReason)
}

// bindIncidentMember freezes what only an incident needs: the authority that revokes the
// predecessor and the environment that the rehearsal fence reads.
func (a *API) bindIncidentMember(ctx context.Context, tenantID, predecessorCAID string, member *migration.RunMember) error {
	identity, err := a.store.GetIdentity(ctx, tenantID, member.IdentityID)
	if err != nil {
		return errors.New("incident cohort identity is no longer inventoried")
	}
	owner, err := a.store.GetOwner(ctx, tenantID, identity.OwnerID)
	if err != nil {
		return errors.New("incident cohort identity has no readable owner environment")
	}
	ownerEnvironment := strings.ToLower(strings.TrimSpace(owner.Environment))
	targetEnvironment := incidentTargetEnvironment(member.Binding.TargetConfig)
	if ownerEnvironment != "" && targetEnvironment != "" && ownerEnvironment != targetEnvironment {
		return errors.New("incident cohort owner and deployment target environments conflict")
	}
	member.Binding.PredecessorCAID = predecessorCAID
	member.Binding.Environment = firstNonEmpty(targetEnvironment, ownerEnvironment)
	return nil
}

// hostNoLongerRetains says why the host of a member cannot restore its previous
// certificate: it keeps one earlier certificate and key, and a later change replaced them.
// It is empty when the restore is possible, or when no host holds the key.
func (a *API) hostNoLongerRetains(ctx context.Context, tenantID string, member migration.RunMember) (string, error) {
	b := member.Binding
	if b.OnAppliance() || b.OnControlPlane() || b.SuccessorFingerprint == "" || member.SuccessorVerdict != migration.VerdictVerified {
		return "", nil
	}
	evidence, found, err := a.store.LastSuccessfulHostDeployEvidence(ctx, tenantID, b.TargetID)
	if err != nil || !found || cleanMigrationFingerprint(evidence.Fingerprint) == cleanMigrationFingerprint(b.SuccessorFingerprint) {
		return "", err
	}
	from := "the CA of before"
	if cert, err := a.store.GetCertificate(ctx, tenantID, b.PredecessorCertificateID); err == nil {
		from = cert.Issuer
	}
	return "the host keeps one earlier certificate, and a later change on this service replaced it. " +
		"Issue a new certificate from " + from + " for this service instead", nil
}

// membersTheHostCannotRestore lists, by identity, every member of the run whose host no
// longer keeps what a rollback would put back.
func (a *API) membersTheHostCannotRestore(ctx context.Context, tenantID string, run migration.Run) (map[string]string, error) {
	out := map[string]string{}
	for _, wave := range run.Waves {
		for _, member := range wave.Members {
			if member.TakenBack {
				continue
			}
			reason, err := a.hostNoLongerRetains(ctx, tenantID, member)
			if err != nil {
				return nil, err
			}
			if reason != "" {
				out[member.IdentityID] = reason
			}
		}
	}
	return out, nil
}

// refuseGoingBackAfterCARevocation keeps a certificate of a revoked CA from coming back:
// every client that checks revocation would refuse it.
func (a *API) refuseGoingBackAfterCARevocation(ctx context.Context, tenantID string, run migration.Run) error {
	if run.Incident == nil {
		return nil
	}
	authority, err := a.store.GetCAAuthority(ctx, tenantID, run.Incident.CompromisedIssuerID)
	if store.IsNotFound(err) {
		return nil
	} else if err != nil {
		return err
	}
	if authority.Status == "revoked" {
		return errStatus(http.StatusConflict, "CA "+authority.CommonName+" is revoked, so its certificates cannot come back. "+
			"To repair a service, issue it a certificate from the new CA")
	}
	return nil
}

// fleetRunSite is one service of a run, with where it stands and when.
type fleetRunSite struct {
	IdentityID  string     `json:"identity_id"`
	Name        string     `json:"name"`
	Service     string     `json:"service"`
	Group       string     `json:"group"`
	State       string     `json:"state"`
	MovedAt     *time.Time `json:"moved_at,omitempty"`
	TakenBackAt *time.Time `json:"taken_back_at,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	CanTakeBack bool       `json:"can_take_back"`
	// CannotTakeBack says why a moved service cannot go back, and what to do instead.
	CannotTakeBack string `json:"cannot_take_back,omitempty"`
}

const (
	fleetSiteWaiting   = "waiting"
	fleetSiteMoving    = "moving"
	fleetSiteMoved     = "moved"
	fleetSiteFailed    = "failed"
	fleetSiteGoingBack = "going_back"
	fleetSiteTakenBack = "taken_back"
	fleetSiteRestored  = "rolled_back"
	fleetSiteRevoked   = "replaced_revoked"
)

func fleetSiteState(run migration.Run, wave migration.RunWave, m migration.RunMember) string {
	switch {
	case m.RevocationVerdict == migration.VerdictVerified:
		return fleetSiteRevoked
	case m.TakenBack:
		return fleetSiteTakenBack
	case run.Status == migration.RunRollingBack && slices.Contains(run.TakeBack, m.IdentityID) && m.RollbackSuccessorVerdict == "":
		return fleetSiteGoingBack
	case m.RollbackSuccessorVerdict == migration.VerdictVerified:
		return fleetSiteRestored
	case m.SuccessorVerdict == migration.VerdictFailed || m.TrustVerdict == migration.VerdictFailed ||
		m.RollbackSuccessorVerdict == migration.VerdictFailed:
		return fleetSiteFailed
	case m.SuccessorVerdict == migration.VerdictVerified:
		return fleetSiteMoved
	case wave.Started:
		return fleetSiteMoving
	default:
		return fleetSiteWaiting
	}
}

// fleetRunSites is the site list of a run that a person leads.
func (a *API) fleetRunSites(ctx context.Context, tenantID string, run migration.Run) ([]fleetRunSite, error) {
	gone, err := a.membersTheHostCannotRestore(ctx, tenantID, run)
	if err != nil {
		return nil, err
	}
	blocked := ""
	if err := a.refuseGoingBackAfterCARevocation(ctx, tenantID, run); err != nil {
		var refusal *apiError
		if !errors.As(err, &refusal) {
			return nil, err
		}
		blocked = refusal.detail
	}
	if run.Incident.RevocationStarted {
		blocked = "The replaced certificates are revoked, so they cannot come back. To repair a service, issue it a certificate from the new CA."
	}
	var ids []string
	for _, wave := range run.Waves {
		for _, m := range wave.Members {
			ids = append(ids, m.IdentityID)
		}
	}
	identities, err := a.store.ListIdentitiesByIDs(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := []fleetRunSite{}
	for _, wave := range run.Waves {
		for _, m := range wave.Members {
			site := fleetRunSite{IdentityID: m.IdentityID, Service: m.Binding.Target, Group: wave.ID,
				State: fleetSiteState(run, wave, m), TakenBackAt: m.TakenBackAt, RevokedAt: m.RevokedAt}
			if i := slices.IndexFunc(identities, func(id store.Identity) bool { return id.ID == m.IdentityID }); i >= 0 {
				site.Name = identities[i].Name
			}
			if m.SuccessorVerdict == migration.VerdictVerified {
				site.MovedAt = m.LiveVerifiedAt
			}
			if site.State == fleetSiteMoved {
				site.CannotTakeBack = firstNonEmpty(blocked, m.KeptSuccessor, gone[m.IdentityID])
				site.CanTakeBack = site.CannotTakeBack == ""
			}
			out = append(out, site)
		}
	}
	return out, nil
}

type fleetTakeBackRequest struct {
	IdentityIDs []string `json:"identity_ids,omitempty"`
	Group       string   `json:"group,omitempty"`
	Reason      string   `json:"reason"`
}

// membersToTakeBack turns a named group or named services into the members to restore.
func membersToTakeBack(run migration.Run, req fleetTakeBackRequest) ([]string, error) {
	if (req.Group == "") == (len(req.IdentityIDs) == 0) {
		return nil, errors.New("name a group or identity_ids, not both")
	}
	if req.Group == "" {
		return req.IdentityIDs, nil
	}
	var ids []string
	for _, wave := range run.Waves {
		if wave.ID != req.Group {
			continue
		}
		for _, m := range wave.Members {
			if m.SuccessorVerdict == migration.VerdictVerified && !m.TakenBack {
				ids = append(ids, m.IdentityID)
			}
		}
	}
	if len(ids) == 0 {
		return nil, fmt.Errorf("group %s has no service on the new certificate", req.Group)
	}
	return ids, nil
}

// takeBackRun checks what only the control plane knows before the engine queues a restore.
func (a *API) takeBackRun(ctx context.Context, tenantID string, run migration.Run, req fleetTakeBackRequest) ([]string, error) {
	if err := a.refuseGoingBackAfterCARevocation(ctx, tenantID, run); err != nil {
		return nil, err
	}
	ids, err := membersToTakeBack(run, req)
	if err != nil {
		return nil, errStatusFrom(http.StatusBadRequest, err)
	}
	gone, err := a.membersTheHostCannotRestore(ctx, tenantID, run)
	if err != nil {
		return nil, err
	}
	for _, wave := range run.Waves {
		for _, m := range wave.Members {
			if reason := gone[m.IdentityID]; reason != "" && slices.Contains(ids, m.IdentityID) {
				return nil, errStatus(http.StatusConflict, m.Binding.Target+" cannot go back: "+reason)
			}
		}
	}
	return ids, nil
}
