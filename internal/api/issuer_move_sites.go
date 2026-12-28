// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"maps"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/heldkey"
	"trstctl.com/trstctl/internal/keyposture"
	"trstctl.com/trstctl/internal/store"
)

// Where the certificates of one authority are installed. A managed site has a destination
// and an identity. A found site is a certificate file that an agent's scan read on a host,
// with the key file the same agent read beside it. Everything else is listed with the
// reason it cannot be moved from here and what would change that.

const (
	issuerSiteManaged    = "managed"
	issuerSiteFound      = "found"
	issuerSiteCannotMove = "cannot_move"

	// issuerSitePage bounds each read while the estate is walked.
	issuerSitePage = 500
)

// issuerMoveSelector names whose certificates move: exactly one field is set.
type issuerMoveSelector struct {
	DistrustEntry string `json:"distrust_entry,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	AuthorityID   string `json:"authority_id,omitempty"`
}

type issuerSite struct {
	Key           string `json:"key"`
	Kind          string `json:"kind"`
	Name          string `json:"name"`
	CertificateID string `json:"certificate_id"`
	Fingerprint   string `json:"fingerprint"`
	OwnerID       string `json:"owner_id,omitempty"`
	IdentityID    string `json:"identity_id,omitempty"`
	TargetID      string `json:"target_id,omitempty"`
	TargetName    string `json:"target_name,omitempty"`
	Connector     string `json:"connector,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	AgentName     string `json:"agent_name,omitempty"`
	CertPath      string `json:"cert_path,omitempty"`
	KeyPath       string `json:"key_path,omitempty"`
	Address       string `json:"address,omitempty"`
	CurrentKey    string `json:"current_key,omitempty"`
	Reason        string `json:"reason,omitempty"`
	// Proof says, for a found site, whose word makes it a site: the host's own proof of the
	// key, or a person's confirmation. ProofNote says it in a sentence.
	Proof     string `json:"proof,omitempty"`
	ProofNote string `json:"proof_note,omitempty"`

	// What the scan and the inventory know for the proof; none of it is shown.
	hostProves bool
	// issuerCheck says what vouches for the known authority, or is "" when none is known.
	issuerCheck string
	issuerName  string
	spki        string
}

type issuerSiteList struct {
	Authority  string       `json:"authority"`
	IssuerName string       `json:"issuer_name"`
	Items      []issuerSite `json:"items"`
	Total      int          `json:"total"`
	Truncated  bool         `json:"truncated,omitempty"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// issuerMatch resolves a selector to its stable name, the name shown to people, and the
// test a certificate has to pass.
func (a *API) issuerMatch(ctx context.Context, tenantID string, sel issuerMoveSelector) (string, string, func(store.Certificate) bool, error) {
	set := 0
	for _, v := range []string{sel.DistrustEntry, sel.Issuer, sel.AuthorityID} {
		if strings.TrimSpace(v) != "" {
			set++
		}
	}
	if set != 1 || len(sel.DistrustEntry) > 256 || len(sel.Issuer) > 1024 {
		return "", "", nil, errStatus(http.StatusBadRequest, "name whose certificates move with exactly one of distrust_entry, issuer or authority_id")
	}
	switch {
	case sel.DistrustEntry != "":
		discovered, _, err := a.discoveredKeyVerdicts(ctx, tenantID)
		if err != nil {
			return "", "", nil, err
		}
		entry := strings.TrimSpace(sel.DistrustEntry)
		return "distrust:" + entry, entry, func(c store.Certificate) bool {
			return strings.EqualFold(rogueCertificateVerdict(c, discovered).DistrustEntry, entry)
		}, nil
	case sel.Issuer != "":
		return "issuer:" + sel.Issuer, sel.Issuer, func(c store.Certificate) bool { return c.Issuer == sel.Issuer }, nil
	}
	if !validUUIDText(sel.AuthorityID) {
		return "", "", nil, errStatus(http.StatusBadRequest, "authority_id must be a UUID")
	}
	ca, err := a.store.GetCAAuthority(ctx, tenantID, sel.AuthorityID)
	if err != nil {
		return "", "", nil, err
	}
	der, err := certinfo.LeafDER([]byte(ca.CertificatePEM))
	if err != nil {
		return "", "", nil, err
	}
	authority, err := certinfo.Inspect(der)
	if err != nil {
		return "", "", nil, err
	}
	return "authority:" + ca.ID, ca.CommonName, func(c store.Certificate) bool {
		if c.Issuer != authority.Subject {
			return false
		}
		// Two authorities can share a name; the key identifiers tell them apart.
		info, ok := certificateFacts(c)
		return !ok || info.AuthorityKeyID == "" || authority.SubjectKeyID == "" || info.AuthorityKeyID == authority.SubjectKeyID
	}, nil
}

// certificateFacts reads the recorded bytes of a certificate, when the inventory has them.
func certificateFacts(c store.Certificate) (certinfo.Info, bool) {
	der := c.CertificateDER
	if len(c.CertificatePEM) > 0 {
		if parsed, err := certinfo.LeafDER(c.CertificatePEM); err == nil {
			der = parsed
		}
	}
	if len(der) == 0 {
		return certinfo.Info{}, false
	}
	info, err := certinfo.Inspect(der)
	return info, err == nil
}

// siteDNSName is the name an endpoint binding issues for a replaced certificate.
func siteDNSName(c store.Certificate) string {
	for _, san := range c.SANs {
		if net.ParseIP(san) == nil && !strings.ContainsAny(san, "@:/ ") {
			return san
		}
	}
	if cn := keyposture.CommonName(c.Subject); cn != "" && !strings.ContainsAny(cn, "@:/ ") {
		return cn
	}
	return ""
}

// issuerCertificates returns the current server certificates the match selects, by fingerprint.
func (a *API) issuerCertificates(ctx context.Context, tenantID string, match func(store.Certificate) bool) (map[string]store.Certificate, error) {
	out := map[string]store.Certificate{}
	after := store.ZeroUUID
	for {
		page, err := a.store.ListCertificatesPage(ctx, tenantID, after, nil, issuerSitePage, nil)
		if err != nil {
			return nil, err
		}
		for _, c := range page {
			// A certificate that signed itself is an authority or nobody's: it was not issued to a site.
			if c.Status == "revoked" || c.Status == "superseded" || c.Subject == c.Issuer || !match(c) {
				continue
			}
			if info, ok := certificateFacts(c); ok && info.IsCA {
				continue
			}
			out[strings.ToLower(c.Fingerprint)] = c
		}
		if len(page) < issuerSitePage {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// managedIssuerSites are the destinations that serve one of the certificates. The second
// result holds every certificate file that a destination already writes, so a scan of that
// file is not listed as a second site.
func (a *API) managedIssuerSites(ctx context.Context, tenantID string, certs map[string]store.Certificate) ([]issuerSite, map[string]bool, error) {
	type destination struct {
		name, connector            string
		agentID, certPath, keyPath string
	}
	targets, err := a.store.ListDeploymentTargets(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	destinations := make(map[string]destination, len(targets))
	for _, target := range targets {
		var cfg struct {
			AgentID  string `json:"required_agent_id"`
			CertPath string `json:"cert_path"`
			KeyPath  string `json:"key_path"`
		}
		if len(target.Config) > 0 {
			if err := json.Unmarshal(target.Config, &cfg); err != nil {
				return nil, nil, err
			}
		}
		destinations[target.ID] = destination{target.Name, target.Type, cfg.AgentID, cfg.CertPath, cfg.KeyPath}
	}
	var sites []issuerSite
	written := map[string]bool{}
	after := ""
	for {
		page, err := a.store.LifecycleAutomationInventoryAfter(ctx, tenantID, after, issuerSitePage)
		if err != nil {
			return nil, nil, err
		}
		for _, row := range page {
			to, bound := destinations[row.TargetID]
			if !bound {
				continue
			}
			if to.certPath != "" {
				written[to.agentID+"\x00"+to.certPath] = true
			}
			cert, affected := certs[strings.ToLower(row.CertificateFingerprint)]
			if !affected {
				continue
			}
			site := issuerSite{Key: "identity:" + row.IdentityID, Kind: issuerSiteManaged, Name: row.IdentityName,
				CertificateID: cert.ID, Fingerprint: cert.Fingerprint, OwnerID: row.OwnerID, IdentityID: row.IdentityID,
				TargetID: row.TargetID, TargetName: to.name, Connector: to.connector, AgentID: to.agentID,
				CertPath: to.certPath, KeyPath: to.keyPath}
			if row.IdentityStatus == "renewing" {
				site.Kind, site.Reason = issuerSiteCannotMove, "A renewal of this site is running. List the sites again when it has finished."
			}
			sites = append(sites, site)
		}
		if len(page) < issuerSitePage {
			break
		}
		after = page[len(page)-1].IdentityID
	}
	// A destination that went back to a certificate that only a scan knew is a site of it again.
	restored, err := a.store.ListRestoredFoundSites(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range restored {
		to, bound := destinations[row.TargetID]
		cert, affected := certs[strings.ToLower(row.Fingerprint)]
		if bound && affected {
			sites = append(sites, issuerSite{Key: "identity:" + row.IdentityID, Kind: issuerSiteManaged, Name: row.IdentityName,
				CertificateID: cert.ID, Fingerprint: cert.Fingerprint, OwnerID: row.OwnerID, IdentityID: row.IdentityID,
				TargetID: row.TargetID, TargetName: to.name, Connector: to.connector, AgentID: to.agentID,
				CertPath: to.certPath, KeyPath: to.keyPath})
		}
	}
	return sites, written, nil
}

// sightings are the places the scans still see one certificate.
type sightings struct {
	files     []issuerSite
	addresses []string
	// authority is true when a reader found the certificate to be a CA certificate, which
	// sits in a chain file and is not a site.
	authority bool
}

type issuerScan struct {
	api     *API
	tenant  string
	agents  map[string]store.Agent
	sources map[string]store.DiscoverySource
}

func (a *API) newIssuerScan(ctx context.Context, tenantID string) (*issuerScan, error) {
	scan := &issuerScan{api: a, tenant: tenantID, agents: map[string]store.Agent{}, sources: map[string]store.DiscoverySource{}}
	afterID := store.ZeroUUID
	page, err := a.store.ListAgentsPage(ctx, tenantID, nil, afterID, issuerSitePage)
	for {
		if err != nil {
			return nil, err
		}
		for _, agent := range page {
			scan.agents[agent.Name] = agent
		}
		if len(page) < issuerSitePage {
			return scan, nil
		}
		last := page[len(page)-1]
		page, err = a.store.ListAgentsPage(ctx, tenantID, &last.CreatedAt, last.ID, issuerSitePage)
	}
}

func (s *issuerScan) source(ctx context.Context, id string) (store.DiscoverySource, error) {
	if source, ok := s.sources[id]; ok {
		return source, nil
	}
	source, err := s.api.store.GetDiscoverySource(ctx, s.tenant, id)
	if err != nil {
		return source, err
	}
	s.sources[id] = source
	return source, nil
}

// reporter names the agent whose own scan a source holds, and what that scan reads. Any other
// source, such as a list that a person wrote, speaks for no agent, whatever its findings say.
func (s *issuerScan) reporter(ctx context.Context, sourceID string) (agent store.Agent, scan string, known bool, err error) {
	source, err := s.source(ctx, sourceID)
	if err != nil || source.Kind != "agent" {
		return store.Agent{}, "", false, err
	}
	var cfg struct {
		Agent      string `json:"agent"`
		SourceKind string `json:"source_kind"`
	}
	if len(source.Config) > 0 {
		_ = json.Unmarshal(source.Config, &cfg)
	}
	agent, known = s.agents[cfg.Agent]
	return agent, cfg.SourceKind, known, nil
}

// findings reads every finding that names one of the fingerprints, many of them at a time.
func (s *issuerScan) findings(ctx context.Context, filter store.DiscoveryFindingFilter, fingerprints []string, use func(store.DiscoveryFinding) error) error {
	for chunk := range slices.Chunk(fingerprints, issuerSitePage) {
		filter.Fingerprints = chunk
		after := store.ZeroUUID
		for {
			page, err := s.api.store.ListDiscoveryFindingsFiltered(ctx, s.tenant, filter, after, issuerSitePage)
			if err != nil {
				return err
			}
			for _, row := range page {
				if err := use(row); err != nil {
					return err
				}
			}
			if len(page) < issuerSitePage {
				break
			}
			after = page[len(page)-1].ID
		}
	}
	return nil
}

// sightings reads where the scans still see each of the certificates.
func (s *issuerScan) sightings(ctx context.Context, fingerprints []string) (map[string]*sightings, error) {
	out := make(map[string]*sightings, len(fingerprints))
	for _, fingerprint := range fingerprints {
		out[fingerprint] = &sightings{}
	}
	type foundFile struct {
		issuerSite
		fingerprint, spki string
	}
	var files []foundFile
	err := s.findings(ctx, store.DiscoveryFindingFilter{State: "open", ExcludeKind: "trust-store"}, fingerprints, func(row store.DiscoveryFinding) error {
		seen := out[row.Fingerprint]
		agent, scan, known, err := s.reporter(ctx, row.SourceID)
		if err != nil {
			return err
		}
		if scan != discovery.SourceFilesystem {
			if _, _, err := net.SplitHostPort(row.Ref); err == nil && !slices.Contains(seen.addresses, row.Ref) {
				seen.addresses = append(seen.addresses, row.Ref)
			}
			return nil
		}
		if !known {
			return nil
		}
		var meta map[string]any
		if len(row.Metadata) > 0 {
			_ = json.Unmarshal(row.Metadata, &meta)
		}
		if meta["is_ca"] == "true" {
			seen.authority = true
			return nil
		}
		spki, _ := meta[discovery.MetadataSPKI].(string)
		site := issuerSite{Key: "file:" + agent.ID + ":" + row.Ref, Kind: issuerSiteFound, AgentID: agent.ID,
			AgentName: agent.Name, CertPath: row.Ref, hostProves: heldkey.AgentProves(agent), spki: spki}
		if !slices.Contains(agent.Roles, "host") {
			site.Kind, site.Reason = issuerSiteCannotMove, "Agent "+agent.Name+" cannot install certificates. Start it with the host role, then list the sites again."
		}
		files = append(files, foundFile{site, row.Fingerprint, spki})
		return nil
	})
	if err != nil {
		return nil, err
	}
	spkis := map[string]bool{}
	for _, f := range files {
		if f.spki != "" {
			spkis[f.spki] = true
		}
	}
	keys, err := s.keyFiles(ctx, slices.Sorted(maps.Keys(spkis)))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		f.KeyPath = keys[agentKey{f.AgentID, f.spki}]
		out[f.fingerprint].files = append(out[f.fingerprint].files, f.issuerSite)
	}
	for _, seen := range out {
		sort.Strings(seen.addresses)
	}
	return out, nil
}

// agentKey is a public key that one agent found.
type agentKey struct{ agentID, spki string }

// keyFiles holds, for each public key, the one private key file that an agent's own scan read for
// it. Two such files on one host leave the choice to a person.
func (s *issuerScan) keyFiles(ctx context.Context, spkis []string) (map[agentKey]string, error) {
	found := map[agentKey]string{}
	several := map[agentKey]bool{}
	err := s.findings(ctx, store.DiscoveryFindingFilter{Kind: discovery.FindingKindPrivateKey}, spkis, func(row store.DiscoveryFinding) error {
		agent, scan, known, err := s.reporter(ctx, row.SourceID)
		if err != nil || !known || scan != discovery.SourcePrivateKey {
			return err
		}
		key := agentKey{agent.ID, row.Fingerprint}
		if path, ok := found[key]; ok && path != row.Ref {
			several[key] = true
		}
		found[key] = row.Ref
		return nil
	})
	for key := range several {
		delete(found, key)
	}
	return found, err
}

// issuerSites lists every site of the selected certificates in a stable order, those that
// can move first.
func (a *API) issuerSites(ctx context.Context, tenantID string, sel issuerMoveSelector) (issuerSiteList, error) {
	authority, name, match, err := a.issuerMatch(ctx, tenantID, sel)
	if err != nil {
		return issuerSiteList{}, err
	}
	out := issuerSiteList{Authority: authority, IssuerName: name, Items: []issuerSite{}}
	certs, err := a.issuerCertificates(ctx, tenantID, match)
	if err != nil || len(certs) == 0 {
		return out, err
	}
	managed, written, err := a.managedIssuerSites(ctx, tenantID, certs)
	if err != nil {
		return out, err
	}
	scan, err := a.newIssuerScan(ctx, tenantID)
	if err != nil {
		return out, err
	}
	fingerprints := make([]string, 0, len(certs))
	for fingerprint := range certs {
		fingerprints = append(fingerprints, fingerprint)
	}
	sort.Strings(fingerprints)
	managedAt := map[string][]issuerSite{}
	for _, site := range managed {
		fingerprint := strings.ToLower(site.Fingerprint)
		managedAt[fingerprint] = append(managedAt[fingerprint], site)
	}
	places, err := scan.sightings(ctx, fingerprints)
	if err != nil {
		return out, err
	}
	known := map[string]string{}
	for _, fingerprint := range fingerprints {
		cert, seen := certs[fingerprint], places[fingerprint]
		if seen.authority {
			continue
		}
		current, _ := certificateKeySize(cert)
		for _, site := range managedAt[fingerprint] {
			site.CurrentKey = current
			if len(seen.addresses) == 1 {
				site.Address = seen.addresses[0]
			}
			out.Items = append(out.Items, site)
		}
		for _, site := range seen.files {
			if written[site.AgentID+"\x00"+site.CertPath] {
				continue
			}
			site.CertificateID, site.Fingerprint, site.CurrentKey = cert.ID, cert.Fingerprint, current
			site.Name = siteDNSName(cert)
			if cert.OwnerID != nil {
				site.OwnerID = *cert.OwnerID
			}
			site.issuerName = cert.Issuer
			if _, read := known[cert.Issuer]; !read {
				authorities, err := heldkey.Authorities(ctx, a.store, tenantID, cert.Issuer, a.platformCADER())
				if err != nil {
					return out, err
				}
				known[cert.Issuer] = vouchedBy(authorities)
			}
			site.issuerCheck = known[cert.Issuer]
			if site.Name == "" {
				site.Kind, site.Reason = issuerSiteCannotMove, "The certificate names no DNS name, so a replacement cannot be requested for it. Set up the replacement on the Destinations page."
			}
			if site.Kind == issuerSiteFound {
				site.Proof, site.ProofNote = issuerSiteProof(site, "")
			}
			out.Items = append(out.Items, site)
		}
		// A file that a destination already writes holds a newer certificate than the scan read.
		if len(managedAt[fingerprint]) > 0 || len(seen.files) > 0 {
			continue
		}
		site := issuerSite{Key: "certificate:" + cert.ID, Kind: issuerSiteCannotMove, Name: siteDNSName(cert),
			CertificateID: cert.ID, Fingerprint: cert.Fingerprint, CurrentKey: current,
			Address: strings.Join(seen.addresses, ", ")}
		if len(seen.addresses) > 0 {
			site.Reason = "Seen only over the network. No agent's file scan found this certificate. Run an agent with a certificate scan on that host, then list the sites again. If the address is an appliance, add it on the Destinations page."
		} else {
			site.Address = cert.DeploymentLocation
			site.Reason = "No destination and no file scan holds this certificate. Run an agent with a certificate scan where it is installed, or add its destination on the Destinations page."
		}
		out.Items = append(out.Items, site)
	}
	orderIssuerSites(out.Items)
	out.Total = len(out.Items)
	return out, nil
}

const (
	issuerProofHost   = "host"
	issuerProofPerson = "person"
)

// issuerSiteProof says whether the host of a found site proves the key itself or a person
// has to confirm the site. connectorName is empty while no connector is chosen yet.
func issuerSiteProof(site issuerSite, connectorName string) (string, string) {
	reported := "Reported by " + site.AgentName
	switch {
	case !site.hostProves:
		return issuerProofPerson, reported + ", whose agent cannot prove the key. Upgrade that agent, or confirm that this host serves the site."
	case connectorName != "" && !relay.CanProveHeldKey(connectorName):
		return issuerProofPerson, reported + ". The host cannot prove a key for this service. Confirm that this host serves the site."
	case site.issuerCheck == "":
		return issuerProofPerson, reported + "; the host proves the key, but trstctl has no certificate of the issuing authority to check that this certificate is genuine. Import that authority certificate, or confirm that this host serves the site."
	}
	return issuerProofHost, reported + "; the host proves the key before it gets a certificate. The old certificate is checked against " + site.issuerCheck + "."
}

// vouchedBy names, in words, what vouches for the certificates of an issuer.
func vouchedBy(authorities []heldkey.Authority) string {
	var words []string
	for _, authority := range authorities {
		if name := heldkey.SourceInWords(authority.Source); !slices.Contains(words, name) {
			words = append(words, name)
		}
	}
	return strings.Join(words, " or ")
}

func (a *API) platformCADER() []byte {
	if a.platformCA == nil {
		return nil
	}
	return a.platformCA()
}

// orderIssuerSites puts the sites that can move first, so that moving the first page again
// reaches the rest however many cannot.
func orderIssuerSites(items []issuerSite) {
	order := []string{issuerSiteManaged, issuerSiteFound, issuerSiteCannotMove}
	slices.SortStableFunc(items, func(a, b issuerSite) int {
		return slices.Index(order, a.Kind) - slices.Index(order, b.Kind)
	})
}

// issuerSitePageAfter is one page of the list, as many sites as one move holds. The cursor
// is the number of sites on the pages before it.
func issuerSitePageAfter(list issuerSiteList, cursor string) (issuerSiteList, error) {
	start := 0
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil || n < 0 {
			return list, errStatus(http.StatusBadRequest, "cursor is not one of this list")
		}
		start = min(n, len(list.Items))
	}
	end := min(start+maxEndpointBindingBatch, len(list.Items))
	if list.Truncated = end < len(list.Items); list.Truncated {
		list.NextCursor = strconv.Itoa(end)
	}
	list.Items = list.Items[start:end]
	return list, nil
}

// hostFileConnector reports whether a connector installs certificate files through a host agent.
func hostFileConnector(name string) bool {
	vantage, shipped := connector.ShippedTargetVantage(name)
	return shipped && vantage == connector.VantageHostAgent
}

func (a *API) listIssuerMoveSites(w http.ResponseWriter, r *http.Request, tenantID string) {
	q := r.URL.Query()
	list, err := a.issuerSites(r.Context(), tenantID, issuerMoveSelector{DistrustEntry: q.Get("distrust_entry"),
		Issuer: q.Get("issuer"), AuthorityID: q.Get("authority_id")})
	if err == nil {
		list, err = issuerSitePageAfter(list, q.Get("cursor"))
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, list)
}

// issuerMovePermissions are the reads a site list discloses besides certificates.
func issuerMovePermissions() []conditionalPermission {
	return requiredTenantPermissions(authz.DiscoveryRead, authz.ConnectorsRead)
}
