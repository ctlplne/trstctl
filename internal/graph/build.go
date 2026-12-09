// SPDX-License-Identifier: BUSL-1.1

package graph

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/dependencyobs"
	"trstctl.com/trstctl/internal/store"
)

// pageSize bounds each keyset page when reading the paginated inventory tables.
const pageSize = 500

// serviceDependencyFindingKind is the metadata-only observation reported by a
// host/network agent when one known workload relies on one resource. The
// immutable discovery event is the authority; graph.Build only joins its exact
// workload name to the tenant's owner model and its exact target to a resource.
const serviceDependencyFindingKind = dependencyobs.Kind

// Build constructs the credential graph for a tenant from its inventory. The
// mapping (F21):
//
//   - owners            → workload nodes      (the principals that hold credentials)
//   - issuers           → issuer nodes        (CAs and other authorities)
//   - identities/certs/
//     SSH keys          → credential nodes
//   - deployment targets
//     and locations     → resource nodes      (where credentials live or grant access)
//
// Edges are oriented for blast-radius analysis (impact flows From→To):
// issuer──ISSUED──▶credential, workload──OWNS──▶credential,
// credential──DEPLOYED_TO──▶resource, and credential──GRANTS_ACCESS──▶resource
// for standing SSH access. Certificate issuance is linked best-effort by issuer
// name; identities carry a real issuer foreign key.
//
// Every read is tenant-scoped through the store (AN-1); the graph never spans
// tenants.
func Build(ctx context.Context, st *store.Store, tenantID string) (*Graph, error) {
	return BuildWith(ctx, st, tenantID, BuildOptions{})
}

// BuildOptions narrows what BuildWith reads.
type BuildOptions struct {
	// OmitAccess leaves out the access side (G1): tenant members and their
	// roles, AI agents, API tokens, machine sessions, PAM sessions,
	// dynamic-secret leases, approvals, and the resources only those reach.
	// Who holds what is access:read data, so a reader holding graph:read
	// without access:read gets the graph without it (G1-L2).
	OmitAccess bool
	// IncludeSecrets adds the secret store to the access side (G1-L4): one
	// scope per secrets-project environment (and the store's root for names
	// in no project), the names in the open ones, and who may read each
	// scope. Names are secrets:read data, so only a reader holding it asks.
	IncludeSecrets bool
	// PAMTargets are the PAM targets the deployment configures statically
	// (G1-L5): they are not in the store, so the caller names them, each
	// with the dynamic-secret provider it signs in through.
	PAMTargets []PAMTargetRef
	// AgentChains lists the AGID chain-bound credentials and their
	// delegation chains (Q4-L4); nil leaves them out.
	AgentChains AgentChainSource
}

// PAMTargetRef is a PAM target from static configuration.
type PAMTargetRef struct {
	TargetType string
	ID         string
	ProviderID string
}

// BuildWith is Build with options.
func BuildWith(ctx context.Context, st *store.Store, tenantID string, opts BuildOptions) (*Graph, error) {
	g := New()

	owners, err := st.ListOwners(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	ownerByName := make(map[string]string, len(owners))
	for _, o := range owners {
		g.AddNode(Node{
			ID:    workloadID(o.ID),
			Kind:  KindWorkload,
			Name:  o.Name,
			Attrs: map[string]string{"owner_kind": string(o.Kind)},
		})
		if _, duplicate := ownerByName[o.Name]; duplicate {
			// An empty ID is an ambiguity marker. Guessing which same-named
			// owner a workload means would manufacture a dependency edge.
			ownerByName[o.Name] = ""
			continue
		}
		ownerByName[o.Name] = o.ID
	}

	issuers, err := st.ListIssuers(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	issuerByName := make(map[string]string, len(issuers)) // issuer name → node ID
	issuerAnchors := newIssuerAnchorIndex(issuers)
	for _, is := range issuers {
		nid := issuerID(is.ID)
		attrs := map[string]string{"issuer_kind": string(is.Kind)}
		if info, ok := managedIssuerCertificateInfo(is); ok {
			attrs["certificate_subject"] = info.Subject
			attrs["certificate_fingerprint"] = info.SHA256Fingerprint
			attrs["spki_sha256"] = info.SPKISHA256
			attrs["subject_key_id"] = info.SubjectKeyID
		}
		g.AddNode(Node{
			ID:    nid,
			Kind:  KindIssuer,
			Name:  is.Name,
			Attrs: attrs,
		})
		issuerByName[is.Name] = nid
	}

	// Deployment targets first, so their richer attributes win over the bare
	// resource nodes synthesized from credential locations below.
	targets, err := st.ListDeploymentTargets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		g.AddNode(Node{
			ID:    resourceID(t.Name),
			Kind:  KindResource,
			Name:  t.Name,
			Attrs: map[string]string{"target_type": t.Type, "target_id": t.ID},
		})
	}

	// Identities carry real owner and issuer foreign keys.
	idents, err := st.ListIdentities(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, it := range idents {
		nid := credentialID("id", it.ID)
		g.AddNode(Node{
			ID:    nid,
			Kind:  KindCredential,
			Name:  it.Name,
			Attrs: map[string]string{"credential_kind": string(it.Kind), "status": it.Status},
		})
		if it.OwnerID != "" {
			g.AddEdge(Edge{From: workloadID(it.OwnerID), To: nid, Type: EdgeOwns, Source: "identity owner reference", Confidence: "authoritative"})
		}
		if it.IssuerID != nil {
			g.AddEdge(Edge{From: issuerID(*it.IssuerID), To: nid, Type: EdgeIssued, Source: "identity issuer reference", Confidence: "authoritative"})
		}
		for _, loc := range identityResourceRefs(it.Attributes) {
			ensureResource(g, loc)
			g.AddEdge(Edge{From: nid, To: resourceID(loc), Type: EdgeDeployedTo, Source: "identity deployment attribute", Confidence: "observed"})
		}
	}

	findings, err := allDiscoveryFindings(ctx, st, tenantID)
	if err != nil {
		return nil, err
	}
	needDER := false
	for _, finding := range findings {
		if storedPrivateKeySPKI(finding) != "" {
			needDER = true
			break
		}
	}
	certs, err := allCertificates(ctx, st, tenantID, needDER, !opts.OmitAccess)
	if err != nil {
		return nil, err
	}
	for _, c := range certs {
		nid := credentialID("cert", c.ID)
		node := certificateNode(c)
		node.ID = nid
		g.AddNode(node)
		if c.OwnerID != nil {
			g.AddEdge(Edge{From: workloadID(*c.OwnerID), To: nid, Type: EdgeOwns, Source: "certificate owner reference", Confidence: "authoritative"})
		}
		if c.DeploymentLocation != "" {
			ensureResource(g, c.DeploymentLocation)
			g.AddEdge(Edge{From: nid, To: resourceID(c.DeploymentLocation), Type: EdgeDeployedTo, Source: "certificate deployment inventory", Confidence: "observed"})
		}
		if isID, ok := issuerByName[c.Issuer]; ok {
			g.AddEdge(Edge{From: isID, To: nid, Type: EdgeIssued, Source: "certificate issuer-name correlation", Confidence: "inferred"})
		}
	}

	if err := addCertificateIdentityBindings(ctx, st, tenantID, g, certs); err != nil {
		return nil, err
	}

	keys, err := allSSHKeys(ctx, st, tenantID)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		nid := credentialID("ssh", k.ID)
		name := k.Comment
		if name == "" {
			name = k.Fingerprint
		}
		g.AddNode(Node{
			ID:   nid,
			Kind: KindCredential,
			Name: name,
			Attrs: map[string]string{
				"key_type":        k.KeyType,
				"fingerprint":     k.Fingerprint,
				"source":          k.Source,
				"standing_access": strconv.FormatBool(k.StandingAccess),
				"orphaned":        strconv.FormatBool(k.Orphaned),
			},
		})
		if k.Location != "" {
			ensureResource(g, k.Location)
			edge := EdgeDeployedTo
			if k.StandingAccess {
				edge = EdgeGrantsAccess
			}
			g.AddEdge(Edge{From: nid, To: resourceID(k.Location), Type: edge, Source: "SSH key inventory", Confidence: "observed"})
		}
	}

	// Cryptographic assets from the CBOM (F52): each observed crypto usage is a
	// node, linked to the resource that exhibits it.
	assets, err := st.ListCryptoAssets(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, a := range assets {
		nid := "crypto:" + a.ID
		name := firstNonEmpty(a.Algorithm, a.Protocol, a.Cipher)
		g.AddNode(Node{
			ID:   nid,
			Kind: KindCryptoAsset,
			Name: name,
			Attrs: map[string]string{
				"asset_kind":         a.Kind,
				"location":           a.Location,
				"algorithm":          a.Algorithm,
				"protocol":           a.Protocol,
				"cipher":             a.Cipher,
				"strength":           a.Strength,
				"quantum_vulnerable": strconv.FormatBool(a.QuantumVulnerable),
				"out_of_policy":      strconv.FormatBool(a.OutOfPolicy),
			},
		})
		if a.Location != "" {
			ensureResource(g, a.Location)
			g.AddEdge(Edge{From: resourceID(a.Location), To: nid, Type: EdgeExhibits, Source: "CBOM inventory", Confidence: "observed"})
		}
	}

	// A172-L3: a private key found in a secret store links to the
	// certificate for its public key. The certificates' key hashes are read
	// only when a stored key needs them.
	var certsBySPKI map[string][]string
	certificatesForKey := func(spki string) []string {
		if certsBySPKI == nil {
			certsBySPKI = map[string][]string{}
			for _, c := range certs {
				if info, err := certinfo.Inspect(c.CertificateDER); err == nil && info.SPKISHA256 != "" {
					key := strings.ToLower(info.SPKISHA256)
					certsBySPKI[key] = append(certsBySPKI[key], credentialID("cert", c.ID))
				}
			}
		}
		return certsBySPKI[strings.ToLower(spki)]
	}

	cloudFindings, err := addCloudMachineAssessments(ctx, st, tenantID, g, findings, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	gcpFindings, err := addGCPMachineIdentities(ctx, st, tenantID, g, findings)
	if err != nil {
		return nil, err
	}
	azureFindings, err := addAzureMachineIdentities(ctx, st, tenantID, g, findings)
	if err != nil {
		return nil, err
	}
	agentEvidence := newAgentFindingEvidence(st, tenantID)
	for _, f := range findings {
		if cloudFindings[f.ID] || gcpFindings[f.ID] || azureFindings[f.ID] {
			continue
		}
		diagnostic := ""
		// A finding's kind and metadata are author-controlled for manual imports.
		// Only a terminal report bound to the mTLS-authenticated agent may drive
		// executable trust and dependency edges.
		if f.Kind == serviceDependencyFindingKind || f.Kind == trustStoreFindingKind {
			verified, err := agentEvidence.verified(ctx, f)
			if err != nil {
				return nil, fmt.Errorf("graph: agent finding %s: %w", f.ID, err)
			}
			if verified {
				dependency, err := addServiceDependencyFinding(g, f, ownerByName)
				if err != nil {
					diagnostic = "dependency edge omitted: " + err.Error()
				} else if dependency {
					continue
				}
				if addTrustStoreFinding(g, f, issuerAnchors) {
					continue
				}
			}
		}
		// Findings without a verified edge remain visible as generic discovery
		// rows, without a host trust or service dependency edge.
		nid := "disc:" + f.ID
		attrs := map[string]string{
			"credential_kind": f.Kind,
			"discovery_ref":   f.Ref,
			"source_id":       f.SourceID,
			"run_id":          f.RunID,
			"provenance":      f.Provenance,
			"fingerprint":     f.Fingerprint,
			"risk_score":      strconv.Itoa(f.RiskScore),
		}
		if diagnostic != "" {
			attrs["diagnostic"] = diagnostic
		}
		g.AddNode(Node{
			ID:    nid,
			Kind:  KindCredential,
			Name:  f.Ref,
			Attrs: attrs,
		})
		if f.Provenance != "" {
			ensureResource(g, f.Provenance)
			g.AddEdge(Edge{
				From:       nid,
				To:         resourceID(f.Provenance),
				Type:       EdgeDeployedTo,
				Source:     discoverySourceLabel(f),
				Confidence: "observed",
			})
		}
		// M3-L3: a cloud access key acts as its principal.
		addCloudKeyPrincipal(g, f, nid)
		if spki := storedPrivateKeySPKI(f); spki != "" {
			for _, cert := range certificatesForKey(spki) {
				g.AddEdge(Edge{From: nid, To: cert, Type: EdgeKeyOf, Source: "stored private key matches the certificate's public key", Confidence: "observed"})
			}
		}
	}

	if !opts.OmitAccess {
		if err := addAccessSources(ctx, st, tenantID, g, certs, time.Now().UTC(), opts); err != nil {
			return nil, err
		}
	}
	return g, nil
}

// agentFindingEvidence caches the tenant-scoped source/run joins needed for
// agent authority. Generic discovery metadata remains visible even when this
// proof is absent, but it cannot drive an executable graph relation.
type agentFindingEvidence struct {
	store    *store.Store
	tenantID string
	sources  map[string]store.DiscoverySource
	runs     map[string]store.DiscoveryRun
}

func newAgentFindingEvidence(st *store.Store, tenantID string) *agentFindingEvidence {
	return &agentFindingEvidence{store: st, tenantID: tenantID,
		sources: map[string]store.DiscoverySource{}, runs: map[string]store.DiscoveryRun{}}
}

func (e *agentFindingEvidence) verified(ctx context.Context, f store.DiscoveryFinding) (bool, error) {
	var metadata struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(f.Metadata, &metadata); err != nil || metadata.AgentID == "" {
		return false, nil
	}
	source, ok := e.sources[f.SourceID]
	if !ok {
		var err error
		source, err = e.store.GetDiscoverySource(ctx, e.tenantID, f.SourceID)
		if err != nil {
			return false, err
		}
		e.sources[f.SourceID] = source
	}
	if source.Kind != "agent" {
		return false, nil
	}
	run, ok := e.runs[f.RunID]
	if !ok {
		var err error
		run, err = e.store.GetDiscoveryRun(ctx, e.tenantID, f.RunID)
		if err != nil {
			return false, err
		}
		e.runs[f.RunID] = run
	}
	return run.SourceID == f.SourceID && (run.Status == "succeeded" || run.Status == "partial") &&
		run.ExecutedByAgentID == metadata.AgentID && run.ExecutedByAgentID != "", nil
}

// addServiceDependencyFinding maps one event-projected agent observation to a
// production CONNECTS_TO edge. It fails closed on an unmapped workload or an
// ambiguous owner instead of silently reporting zero dependents. Both owners
// and findings were read under the same forced tenant scope before this
// function runs.
func addServiceDependencyFinding(g *Graph, finding store.DiscoveryFinding, ownerByName map[string]string) (bool, error) {
	if finding.Kind != serviceDependencyFindingKind {
		return false, nil
	}
	metadata, err := dependencyobs.ParseJSON(finding.Metadata, finding.Ref)
	if err != nil {
		return true, err
	}
	ownerID, ok := ownerByName[metadata.Workload]
	if !ok {
		return true, fmt.Errorf("workload %q has no exact tenant owner mapping", metadata.Workload)
	}
	if ownerID == "" {
		return true, fmt.Errorf("workload %q has an ambiguous tenant owner mapping", metadata.Workload)
	}
	ensureResource(g, metadata.Target)
	// The report proves which agent sent it, not that the agent runs the
	// workload it names. The claim counts as observed only when the workload's
	// owner has a credential deployed on the reporting host; otherwise it is
	// kept as the agent's assertion and no traversal follows it (N0156).
	confidence, source := "observed", discoverySourceLabel(finding)
	if !ownerDeployedOnHost(g, ownerID, metadata.Host) {
		confidence = ConfidenceAgentAsserted
		source += "; the workload's owner has no credential deployed on the reporting host"
	}
	g.AddEdge(Edge{
		From:       workloadID(ownerID),
		To:         resourceID(metadata.Target),
		Type:       EdgeConnectsTo,
		Source:     source,
		Confidence: confidence,
	})
	return true, nil
}

// ownerDeployedOnHost reports whether the graph already places a credential
// the owner owns on host: a deployment location that is the host itself, or
// the host followed by a port or a path.
func ownerDeployedOnHost(g *Graph, ownerID, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, credential := range g.Neighbors(workloadID(ownerID), EdgeOwns) {
		for _, resource := range g.Neighbors(credential.ID, EdgeDeployedTo) {
			location := strings.ToLower(strings.TrimPrefix(resource.ID, "res:"))
			if location == host {
				return true
			}
			if rest, ok := strings.CutPrefix(location, host); ok && (rest[0] == ':' || rest[0] == '/') {
				return true
			}
		}
	}
	return false
}

func discoverySourceLabel(finding store.DiscoveryFinding) string {
	if finding.SourceID != "" {
		return "discovery source " + finding.SourceID
	}
	if finding.Provenance != "" {
		return "discovery provenance " + finding.Provenance
	}
	return "discovery finding"
}

// certificateNode is the one certificate-to-graph mapping. Governance exports
// consume these attributes, so dropping a custody column here would otherwise
// make the interactive inventory truthful and the signed estate summary false.
// storedCredentialFindingKind is a credential found inside a stored secret
// (cloudsecret.FindingKindAPIKey).
const storedCredentialFindingKind = "secret_store_api_key"

// storedPrivateKeySPKI is the public key hash a stored private key's finding
// carries (A172-L3), or "".
func storedPrivateKeySPKI(f store.DiscoveryFinding) string {
	if f.Kind != storedCredentialFindingKind {
		return ""
	}
	var meta struct {
		SPKISHA256 string `json:"spki_sha256"`
	}
	if json.Unmarshal(f.Metadata, &meta) != nil || len(meta.SPKISHA256) != 64 {
		return ""
	}
	return meta.SPKISHA256
}

func certificateNode(c store.GraphCertificate) Node {
	return Node{
		Kind: KindCredential,
		Name: c.Subject,
		Attrs: map[string]string{
			"credential_kind":  "certificate",
			"certificate_id":   c.ID,
			"fingerprint":      c.Fingerprint,
			"subject":          c.Subject,
			"status":           c.Status,
			"serial":           c.Serial,
			"key_origin":       c.KeyOrigin,
			"key_storage":      c.KeyStorage,
			"key_exportable":   c.KeyExportable,
			"key_generated_by": c.KeyGeneratedBy,
		},
	}
}

// firstNonEmpty returns the first non-empty string, or "".
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func workloadID(id string) string           { return "wl:" + id }
func issuerID(id string) string             { return "iss:" + id }
func resourceID(loc string) string          { return "res:" + loc }
func credentialID(prefix, id string) string { return prefix + ":" + id }

func identityResourceRefs(raw json.RawMessage) []string {
	var meta map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &meta) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, key := range []string{"deployment_target", "target", "resource", "location", "provenance"} {
		if v, ok := meta[key].(string); ok {
			add(v)
		}
	}
	for _, key := range []string{"deployment_targets", "resources", "locations", "reachable_resources"} {
		switch vals := meta[key].(type) {
		case []any:
			for _, v := range vals {
				if s, ok := v.(string); ok {
					add(s)
				}
			}
		case []string:
			for _, v := range vals {
				add(v)
			}
		}
	}
	return out
}

// ensureResource adds a resource node for a credential location only if one is
// not already present (so a deployment target's richer node is not clobbered).
func ensureResource(g *Graph, loc string) {
	id := resourceID(loc)
	if _, ok := g.Node(id); !ok {
		g.AddNode(Node{ID: id, Kind: KindResource, Name: loc})
	}
}

// allCertificates reads every certificate for the tenant by paging the keyset.
func allCertificates(ctx context.Context, st *store.Store, tenantID string, includeDER, includeAccess bool) ([]store.GraphCertificate, error) {
	var out []store.GraphCertificate
	after := store.ZeroUUID
	for {
		page, err := st.GraphCertificatesPage(ctx, tenantID, after, pageSize, includeDER, includeAccess)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// allSSHKeys reads every SSH key for the tenant by paging the keyset.
func allSSHKeys(ctx context.Context, st *store.Store, tenantID string) ([]store.SSHKey, error) {
	var out []store.SSHKey
	after := store.ZeroUUID
	for {
		page, err := st.ListSSHKeysPage(ctx, tenantID, after, pageSize)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// allDiscoveryFindings reads every metadata-only discovery finding for the tenant by
// paging the keyset. These are credential references such as secret handles, API-key
// ids, and agent-host inventory records.
func allDiscoveryFindings(ctx context.Context, st *store.Store, tenantID string) ([]store.DiscoveryFinding, error) {
	var out []store.DiscoveryFinding
	after := store.ZeroUUID
	for {
		page, err := st.ListDiscoveryFindingsPage(ctx, tenantID, "", after, pageSize)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			return out, nil
		}
		after = page[len(page)-1].ID
	}
}

// Link exact issuance/delivery authority in bounded pages. Certificate and
// identity nodes stay distinct; deployment attributes retain their own evidence
// confidence downstream of this binding, rather than becoming leaf readback.
func addCertificateIdentityBindings(ctx context.Context, st *store.Store, tenantID string, g *Graph, certs []store.GraphCertificate) error {
	for start := 0; start < len(certs); start += pageSize {
		end := min(start+pageSize, len(certs))
		ids := make([]string, 0, end-start)
		for _, certificate := range certs[start:end] {
			ids = append(ids, certificate.ID)
		}
		bindings, err := st.CertificateIdentityBindings(ctx, tenantID, ids)
		if err != nil {
			return fmt.Errorf("graph: resolve certificate identity bindings: %w", err)
		}
		// Insert in inventory order so repeated reads of the same page
		// serialize the same binding edges. The store orders each identity list.
		for _, certificate := range ids {
			for _, identity := range bindings[certificate] {
				target := credentialID("id", identity)
				if _, ok := g.Node(target); !ok {
					return fmt.Errorf("graph: identity inventory changed while resolving certificate bindings; reload the graph")
				}
				g.AddEdge(Edge{From: credentialID("cert", certificate), To: target, Type: EdgeBoundToIdentity, Source: "retained certificate issuance or delivery identity binding", Confidence: "authoritative"})
			}
		}
	}
	return nil
}
