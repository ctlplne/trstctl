// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// maxNHIInventoryRowsPerSource is the most rows the inventory reads of one kind. A source that
// has more is named in the response and the inventory says that it is not complete.
var maxNHIInventoryRowsPerSource = 50000

// nhiInventoryPageRows is how many rows one database read returns while the inventory pages
// through a source.
const nhiInventoryPageRows = 5000

const nhiInventoryCountingMode = "durable_source_records_not_unique_credentials"

var nhiInventoryCoverage = []string{
	"certificate",
	"ssh_key",
	"private_key",
	"secret",
	"api_key",
	"oauth_app",
	"token",
	"personal_access_token",
	"service_account",
	"iam_role",
	"webhook",
	"workload_identity",
	"agent",
	"privileged_account",
}

type nhiInventoryResponse struct {
	GeneratedAt   time.Time                 `json:"generated_at"`
	Items         []nhiInventoryItem        `json:"items"`
	Summary       map[string]int            `json:"summary"`
	RecordSummary nhiInventoryRecordSummary `json:"record_summary"`
	Coverage      []string                  `json:"coverage"`
	// WithoutOwnerByKind counts the records that name no owner, for each kind of
	// record, and WithoutOwnerScope says what that covers.
	WithoutOwnerByKind map[string]int `json:"without_owner_by_kind"`
	WithoutOwnerScope  string         `json:"without_owner_scope"`
	// Complete is false when a source has more records than the inventory reads. Every count
	// then covers the records read, and TruncatedSources names the sources that were cut.
	Complete         bool     `json:"complete"`
	TruncatedSources []string `json:"truncated_sources"`
	// ItemsTotal is the number of records the counts cover. Items holds the first rows of them
	// when the request names a limit.
	ItemsTotal int `json:"items_total"`
	// Notice says in words that the counts are not complete; it is empty when they are.
	Notice string `json:"notice,omitempty"`
}

// nhiInventoryRecordSummary names the denominator behind the Home cockpit.
// One durable identity, its issued certificate, and a discovery finding may all
// describe the same real-world credential, so these counts deliberately explain
// source records rather than pretending they are deduplicated credentials.
type nhiInventoryRecordSummary struct {
	CountingMode            string `json:"counting_mode"`
	TotalRecords            int    `json:"total_records"`
	ManagedIdentityRecords  int    `json:"managed_identity_records"`
	CertificateRecords      int    `json:"certificate_records"`
	APITokenRecords         int    `json:"api_token_records"`
	AgentRecords            int    `json:"agent_records"`
	DiscoveryFindingRecords int    `json:"discovery_finding_records"`
	// PrivilegedAccountRecords are brokered accounts (A276).
	PrivilegedAccountRecords int `json:"privileged_account_records"`
}

type nhiInventoryItem struct {
	ID           string          `json:"id"`
	TenantID     string          `json:"tenant_id"`
	Kind         string          `json:"kind"`
	Source       string          `json:"source"`
	DisplayName  string          `json:"display_name"`
	OwnerID      string          `json:"owner_id,omitempty"`
	Status       string          `json:"status"`
	Ref          string          `json:"ref,omitempty"`
	Provenance   string          `json:"provenance,omitempty"`
	Fingerprint  string          `json:"fingerprint,omitempty"`
	RiskScore    int             `json:"risk_score,omitempty"`
	Metadata     json.RawMessage `json:"metadata"`
	NotBefore    *time.Time      `json:"not_before,omitempty"`
	NotAfter     *time.Time      `json:"not_after,omitempty"`
	DiscoveredAt *time.Time      `json:"discovered_at,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	// May says what the record may do, as far as trstctl knows it.
	May []string `json:"may"`
	// LastUsed is "recorded" with LastUsedAt, "never" where every use would have
	// been recorded and there is none, or "not_recorded" where nothing can know.
	LastUsed   string     `json:"last_used"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// EndsBy says what ends it.
	EndsBy string `json:"ends_by"`
	// AlsoFound lists the other records of this same object.
	AlsoFound []nhiAlsoFound `json:"also_found,omitempty"`
}

func (a *API) listNHIInventory(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := topRows(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if limit == 0 {
		totals, err := a.nhiTotals.get(r.Context(), tenantID, a.nhiInventory)
		if err != nil {
			a.writeError(w, err)
			return
		}
		a.writeJSON(w, http.StatusOK, totals)
		return
	}
	out, err := a.nhiInventory(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out.Items = firstRows(out.Items, limit)
	a.writeJSON(w, http.StatusOK, out)
}

// pageNHISource reads every row of one source in pages, up to maxNHIInventoryRowsPerSource.
// It reads one row more than that, so it can tell a source that ends at the limit from one that
// goes on, and it reports the second as cut.
func pageNHISource[T any](fetch func(last *T, limit int) ([]T, error)) ([]T, bool, error) {
	var rows []T
	for len(rows) <= maxNHIInventoryRowsPerSource {
		limit := min(nhiInventoryPageRows, maxNHIInventoryRowsPerSource+1-len(rows))
		var last *T
		if len(rows) > 0 {
			last = &rows[len(rows)-1]
		}
		page, err := fetch(last, limit)
		if err != nil {
			return nil, false, err
		}
		rows = append(rows, page...)
		if len(page) < limit {
			break
		}
	}
	if len(rows) > maxNHIInventoryRowsPerSource {
		return rows[:maxNHIInventoryRowsPerSource], true, nil
	}
	return rows, false, nil
}

// identityInUse is false for a retired identity: no site depends on it and nobody has to act on it.
func identityInUse(identity store.Identity) bool {
	return identity.Status != "retired" && identity.Status != "handed_over"
}

// certificateInUse is true only for an active certificate. A root that a host trusts, a certificate
// that no scan finds any more, one that a renewal replaced and one that was revoked are history.
// restored names the replaced certificates that a rollback put back into service.
func certificateInUse(cert store.Certificate, restored map[string]bool) bool {
	return cert.Status == "active" || cert.Status == "superseded" && restored[cert.Fingerprint]
}

func (a *API) nhiInventory(ctx context.Context, tenantID string) (nhiInventoryResponse, error) {
	out := nhiInventoryResponse{
		GeneratedAt: time.Now().UTC(),
		Summary:     map[string]int{},
		RecordSummary: nhiInventoryRecordSummary{
			CountingMode: nhiInventoryCountingMode,
		},
		Coverage:           append([]string(nil), nhiInventoryCoverage...),
		WithoutOwnerByKind: map[string]int{},
		WithoutOwnerScope:  nhiWithoutOwnerScope,
		TruncatedSources:   []string{},
	}
	cut := func(source string, truncated bool) {
		if truncated {
			out.TruncatedSources = append(out.TruncatedSources, source)
		}
	}
	add := func(item nhiInventoryItem) {
		item.Kind = normalizeNHIInventoryKind(item.Kind)
		item.DisplayName = strings.TrimSpace(item.DisplayName)
		if item.DisplayName == "" {
			item.DisplayName = item.Ref
		}
		if item.DisplayName == "" {
			item.DisplayName = item.ID
		}
		if len(item.Metadata) == 0 {
			item.Metadata = json.RawMessage(`{}`)
		}
		out.Items = append(out.Items, item)
		out.Summary[item.Kind]++
		out.RecordSummary.TotalRecords++
		switch item.Source {
		case "identity":
			out.RecordSummary.ManagedIdentityRecords++
		case "certificate_inventory":
			out.RecordSummary.CertificateRecords++
		case "access_api_token":
			out.RecordSummary.APITokenRecords++
		case "agent_fleet":
			out.RecordSummary.AgentRecords++
		case "discovery_finding":
			out.RecordSummary.DiscoveryFindingRecords++
		case "pam_target":
			out.RecordSummary.PrivilegedAccountRecords++
		}
	}

	identities, err := a.store.ListIdentities(ctx, tenantID)
	if err != nil {
		return out, err
	}
	for _, identity := range identities {
		if !identityInUse(identity) {
			continue
		}
		add(nhiInventoryItem{
			ID:          "identity/" + identity.ID,
			TenantID:    identity.TenantID,
			Kind:        identityKindToNHIKind(identity.Kind),
			Source:      "identity",
			DisplayName: identity.Name,
			OwnerID:     identity.OwnerID,
			Status:      identity.Status,
			Ref:         identity.ID,
			Metadata:    sanitizeNHIInventoryMetadata(identity.Attributes),
			NotBefore:   identity.NotBefore,
			NotAfter:    identity.NotAfter,
			CreatedAt:   identity.CreatedAt,
		})
	}

	certificates, truncated, err := pageNHISource(func(last *store.Certificate, limit int) ([]store.Certificate, error) {
		after := store.ZeroUUID
		if last != nil {
			after = last.ID
		}
		return a.store.ListCertificatesPage(ctx, tenantID, after, nil, limit, nil)
	})
	if err != nil {
		return out, err
	}
	cut("certificates", truncated)
	restored, err := a.store.CertificateFingerprintsRestoredByRollback(ctx, tenantID)
	if err != nil {
		return out, err
	}
	for _, cert := range certificates {
		if !certificateInUse(cert, restored) {
			continue
		}
		ownerID := ""
		if cert.OwnerID != nil {
			ownerID = *cert.OwnerID
		}
		name, may, workload := workloadCertificateName(cert)
		if !workload {
			name = firstNonEmpty(cert.Subject, cert.Fingerprint)
		}
		add(nhiInventoryItem{
			May:         may,
			ID:          "certificate/" + cert.ID,
			TenantID:    cert.TenantID,
			Kind:        "certificate",
			Source:      "certificate_inventory",
			DisplayName: name,
			OwnerID:     ownerID,
			Status:      inventoryStatus(cert, out.GeneratedAt),
			Ref:         cert.ID,
			Fingerprint: cert.Fingerprint,
			Metadata: marshalNHIInventoryMetadata(map[string]any{
				"sans":                cert.SANs,
				"issuer":              cert.Issuer,
				"serial":              store.DisplaySerial(cert.Serial),
				"key_algorithm":       cert.KeyAlgorithm,
				"deployment_location": cert.DeploymentLocation,
				"inventory_source":    cert.Source,
			}),
			NotBefore: cert.NotBefore,
			NotAfter:  cert.NotAfter,
			CreatedAt: cert.CreatedAt,
		})
	}

	apiTokens, truncated, err := pageNHISource(func(last *store.APITokenRecord, limit int) ([]store.APITokenRecord, error) {
		after := store.ZeroUUID
		if last != nil {
			after = last.ID
		}
		return a.store.ListAPITokensPage(ctx, tenantID, after, "", true, limit)
	})
	if err != nil {
		return out, err
	}
	cut("api_tokens", truncated)
	tokenIDs := make([]string, 0, len(apiTokens))
	for _, token := range apiTokens {
		tokenIDs = append(tokenIDs, token.ID)
	}
	tokenUsage, err := a.credentialUsageIndex(ctx, tenantID, store.CredentialUsageAPIToken, tokenIDs)
	if err != nil {
		return out, err
	}
	for _, token := range apiTokens {
		status := "active"
		if token.RevokedAt != nil {
			status = "revoked"
		}
		meta := map[string]any{ // #nosec G101 -- identifier/constant matching the secret-name heuristic; no credential value present (CWE-798)
			"token_type": "trstctl_api_token",
			"scopes":     token.Scopes,
			"expires_at": token.ExpiresAt,
		}
		tokenUsage.annotate(meta, token.ID)
		add(nhiInventoryItem{
			ID:          "api-token/" + token.ID,
			TenantID:    token.TenantID,
			Kind:        "token",
			Source:      "access_api_token",
			DisplayName: token.Subject,
			Status:      status,
			Ref:         token.ID,
			Metadata:    marshalNHIInventoryMetadata(meta),
			CreatedAt:   token.CreatedAt,
		})
	}

	// M1: each machine login method in use, with the workloads that log in
	// through it.
	logins, truncated, err := pageNHISource(func(last *store.CredentialUsage, limit int) ([]store.CredentialUsage, error) {
		after := ""
		if last != nil {
			after = last.CredentialID
		}
		return a.store.ListCredentialUsage(ctx, tenantID, store.CredentialUsageMachineAuth, after, limit)
	})
	if err != nil {
		return out, err
	}
	cut("machine_logins", truncated)
	methods := make([]string, 0, len(logins))
	for _, login := range logins {
		methods = append(methods, login.CredentialID)
	}
	loginUsage, err := a.credentialUsageIndex(ctx, tenantID, store.CredentialUsageMachineAuth, methods)
	if err != nil {
		return out, err
	}
	for _, login := range logins {
		meta := map[string]any{"login_method": login.CredentialID}
		loginUsage.annotate(meta, login.CredentialID)
		add(nhiInventoryItem{
			ID:          "machine-login/" + login.CredentialID,
			TenantID:    tenantID,
			Kind:        "workload_identity",
			Source:      "machine_login",
			DisplayName: login.CredentialID + " machine login",
			Status:      "active",
			Ref:         login.CredentialID,
			Metadata:    marshalNHIInventoryMetadata(meta),
			CreatedAt:   login.FirstUsedAt,
		})
	}

	agents, truncated, err := pageNHISource(func(last *store.Agent, limit int) ([]store.Agent, error) {
		if last == nil {
			return a.store.ListAgentsPage(ctx, tenantID, nil, store.ZeroUUID, limit)
		}
		return a.store.ListAgentsPage(ctx, tenantID, &last.CreatedAt, last.ID, limit)
	})
	if err != nil {
		return out, err
	}
	cut("agents", truncated)
	for _, agent := range agents {
		add(nhiInventoryItem{
			ID:          "agent/" + agent.ID,
			TenantID:    agent.TenantID,
			Kind:        "agent",
			Source:      "agent_fleet",
			DisplayName: agent.Name,
			Status:      agent.Status,
			Ref:         agent.ID,
			Metadata: marshalNHIInventoryMetadata(map[string]any{
				"version":      agent.Version,
				"last_seen_at": agent.LastSeenAt,
			}),
			CreatedAt: agent.CreatedAt,
		})
	}

	findings, truncated, err := pageNHISource(func(last *store.DiscoveryFinding, limit int) ([]store.DiscoveryFinding, error) {
		after := store.ZeroUUID
		if last != nil {
			after = last.ID
		}
		return a.store.ListDiscoveryFindingsPage(ctx, tenantID, "", after, limit)
	})
	if err != nil {
		return out, err
	}
	cut("discovery_findings", truncated)
	for _, finding := range findings {
		if finding.Kind == "trust-store" { // a root that a host trusts is no credential in use
			continue
		}
		meta := decodeNHIInventoryMetadata(finding.Metadata)
		add(nhiInventoryItem{
			ID:           "finding/" + finding.ID,
			TenantID:     finding.TenantID,
			Kind:         discoveryFindingToNHIKind(finding.Kind, meta),
			Source:       "discovery_finding",
			DisplayName:  findingDisplayName(finding, meta),
			Status:       nhiFindingStatus(finding, out.GeneratedAt),
			Ref:          finding.Ref,
			Provenance:   finding.Provenance,
			Fingerprint:  finding.Fingerprint,
			RiskScore:    finding.RiskScore,
			Metadata:     nhiInventoryFindingMetadata(finding),
			DiscoveredAt: &finding.DiscoveredAt,
			CreatedAt:    finding.DiscoveredAt,
		})
	}

	// Brokered accounts (A276): every privileged access target trstctl
	// brokers, configured or registered, is a record its owner is assigned
	// to like any other.
	if a.pam != nil {
		targets, err := a.pam.ListPAMTargets(ctx, tenantID)
		if err != nil && !errors.Is(err, ErrPAMUnavailable) {
			return out, err
		}
		for _, target := range targets {
			status := "active"
			if !target.Enabled {
				status = "disabled"
			}
			created := time.Time{}
			if target.RegisteredAt != nil {
				created = *target.RegisteredAt
			}
			add(nhiInventoryItem{
				ID:          PAMAccountInventoryID(target.TargetType, target.ID),
				TenantID:    tenantID,
				Kind:        "privileged_account",
				Source:      "pam_target",
				DisplayName: target.ID + " (" + target.TargetType + ")",
				Status:      status,
				Ref:         target.TargetType + "/" + target.ID,
				Metadata: marshalNHIInventoryMetadata(map[string]any{
					"target_type": target.TargetType, "provider_id": target.ProviderID, "account_secret": target.AccountSecret,
					"folder": target.Folder, "source": target.Source, "gateway": target.GatewayAgentID != "",
				}),
				CreatedAt: created,
			})
		}
	}

	if err := a.addWorkloadRecords(ctx, tenantID, add); err != nil {
		return out, err
	}

	// An ownership assignment (POST /api/v1/ownership/assignments, or a stale
	// NHI handoff) names the accountable owner of a record whatever its source
	// (A101). Identity and certificate rows already carry it through their own
	// projection; a finding, API-token or agent row has no owner column, so
	// without this it stayed orphaned after the handoff.
	assignments, err := a.store.ListOwnershipAssignments(ctx, tenantID)
	if err != nil {
		return out, err
	}
	assigned := make(map[string]string, len(assignments))
	for _, assignment := range assignments {
		assigned[assignment.InventoryID] = assignment.OwnerID
	}
	for i := range out.Items {
		if owner := assigned[out.Items[i].ID]; owner != "" {
			out.Items[i].OwnerID = owner
		}
	}
	shareCertificateOwners(out.Items)
	if err := a.shareIdentityOwners(ctx, tenantID, out.Items); err != nil {
		return out, err
	}
	out.mergeSameObject()
	for i := range out.Items {
		describeNHIRecord(&out.Items[i])
		if out.Items[i].OwnerID == "" {
			out.WithoutOwnerByKind[out.Items[i].Kind]++
		}
	}

	out.Complete = len(out.TruncatedSources) == 0
	if !out.Complete {
		out.Notice = incompleteInventoryNotice(out.TruncatedSources)
	}
	out.ItemsTotal = len(out.Items)

	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.DisplayName != b.DisplayName {
			return a.DisplayName < b.DisplayName
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		return a.ID < b.ID
	})
	return out, nil
}

// shareIdentityOwners gives a certificate record without an owner the owner of the identity
// that the certificate belongs to, such as each renewal that an agent finds on its host.
func (a *API) shareIdentityOwners(ctx context.Context, tenantID string, items []nhiInventoryItem) error {
	var unowned []string
	for _, item := range items {
		if item.Kind == "certificate" && item.OwnerID == "" && item.Fingerprint != "" {
			unowned = append(unowned, item.Fingerprint)
		}
	}
	owners, err := a.store.IdentityOwnersOfFingerprints(ctx, tenantID, unowned)
	if err != nil {
		return err
	}
	for i := range items {
		if items[i].Kind == "certificate" && items[i].OwnerID == "" {
			items[i].OwnerID = owners[items[i].Fingerprint]
		}
	}
	return nil
}

// shareCertificateOwners gives every record of one certificate the owner that any of them
// has: the certificate and each place discovery found it carry the same fingerprint, so
// one assignment answers for all of them. The certificate's own owner wins over a place's.
func shareCertificateOwners(items []nhiInventoryItem) {
	ownerByFingerprint := map[string]string{}
	for pass := 0; pass < 2; pass++ {
		for _, item := range items {
			if item.Kind != "certificate" || item.Fingerprint == "" || item.OwnerID == "" || (pass == 0 && item.Source != "certificate_inventory") {
				continue
			}
			key := strings.ToLower(item.Fingerprint)
			if _, ok := ownerByFingerprint[key]; !ok {
				ownerByFingerprint[key] = item.OwnerID
			}
		}
	}
	for i := range items {
		if items[i].Kind == "certificate" && items[i].OwnerID == "" && items[i].Fingerprint != "" {
			items[i].OwnerID = ownerByFingerprint[strings.ToLower(items[i].Fingerprint)]
		}
	}
}

// nhiWithoutOwnerScope says what this inventory counts as without an owner.
const nhiWithoutOwnerScope = "Counts every record in this inventory that names no owner: certificates, managed identities, API tokens, agents, " +
	"discovery findings and the rest, each listed by kind. A certificate and the identity that manages it are separate records. " +
	"The certificate health view counts active certificates only."

func identityKindToNHIKind(kind store.IdentityKind) string {
	switch kind {
	case store.KindX509Certificate:
		return "certificate"
	case store.KindSSHCertificate, store.KindSSHKey:
		return "ssh_key"
	case store.KindSecret:
		return "secret"
	case store.KindAPIKey:
		return "api_key"
	case store.KindWorkloadIdentity:
		return "workload_identity"
	default:
		return string(kind)
	}
}

func discoveryFindingToNHIKind(kind string, metadata map[string]any) string {
	if kind == "gcp_machine_identity" || kind == "azure_machine_identity" {
		return "service_account"
	}
	if kind == "cloud_machine_entitlement" {
		if identity, ok := metadata["identity"].(map[string]any); ok {
			if principal, ok := identity["principal"].(map[string]any); ok {
				if principal["kind"] == "iam_role" {
					return "iam_role"
				}
				if principal["kind"] == "iam_user" {
					return "service_account"
				}
			}
		}
	}

	if strings.TrimSpace(kind) == "non_human_identity" {
		return normalizeNHIInventoryKind(metadataString(metadata, "credential_kind"))
	}
	switch normalizeNHIInventoryKind(kind) {
	case "oauth_grant":
		return "oauth_app"
	case "cloud_secret", "secret_store":
		return "secret"
	case "cloud_certificate", "ct_log":
		return "certificate"
	default:
		return normalizeNHIInventoryKind(kind)
	}
}

func normalizeNHIInventoryKind(raw string) string {
	kind := strings.ToLower(strings.TrimSpace(raw))
	kind = strings.ReplaceAll(kind, "-", "_")
	kind = strings.ReplaceAll(kind, " ", "_")
	switch kind {
	case "", "non_human_identity":
		return "unknown"
	case "cert", "x509", "x509_cert", "x509_certificate", "tls_certificate", "certificate", "cloud_certificate", "ct_log":
		return "certificate"
	case "ssh", "ssh_key", "deploy_key", "public_key", "ssh_certificate":
		return "ssh_key"
	case "private_key":
		return "private_key"
	case "service_account", "svc_account", "machine_user", "service_principal":
		return "service_account"
	case "oauth", "oauth_app", "oauth_client", "oidc_client", "github_app", "oauth_grant":
		return "oauth_app"
	case "iam_role", "role", "aws_role", "gcp_role", "azure_role":
		return "iam_role"
	case "api_key", "access_key", "access_key_id", "cloud_access_key":
		return "api_key"
	case "pat", "personal_access_token", "token", "bearer_token", "refresh_token", "session_token", "workflow_token":
		return "token"
	case "secret", "cloud_secret", "secret_store", "shared_secret", "client_secret":
		return "secret"
	case "webhook", "webhook_secret":
		return "webhook"
	case "workload_identity", "workflow_identity", "spiffe_id", "svid", "oidc_workload_identity":
		return "workload_identity"
	default:
		return kind
	}
}

func decodeNHIInventoryMetadata(raw json.RawMessage) map[string]any {
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return map[string]any{}
	}
	return out
}

// nhiInventoryFindingMetadata is the inventory's view of a finding's stored
// metadata. Rows recorded by older builds may hold a raw provider failure
// string or a refused origin on an attack-path finding; show the same
// class-only view the findings and exposure-posture routes show (C0338).
func nhiInventoryFindingMetadata(finding store.DiscoveryFinding) json.RawMessage {
	metadata := finding.Metadata
	if finding.Kind == orchestrator.AttackPathFindingKind {
		metadata = attackPathFindingMetadataView(metadata, finding.AttackPathRefusedOrigin)
	}
	return sanitizeNHIInventoryMetadata(metadata)
}

func sanitizeNHIInventoryMetadata(raw json.RawMessage) json.RawMessage {
	meta := decodeNHIInventoryMetadata(raw)
	removeNHIInventorySecrets(meta)
	return marshalNHIInventoryMetadata(meta)
}

func removeNHIInventorySecrets(v any) {
	switch x := v.(type) {
	case map[string]any:
		for key, value := range x {
			if inlineSecretKey(key) {
				delete(x, key)
				continue
			}
			removeNHIInventorySecrets(value)
		}
	case []any:
		for _, value := range x {
			removeNHIInventorySecrets(value)
		}
	}
}

func marshalNHIInventoryMetadata(v map[string]any) json.RawMessage {
	if v == nil {
		return json.RawMessage(`{}`)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(b)
}

// findingDisplayName names a finding by what it is. A certificate seen at an endpoint or in a
// file is named by its subject and says where, so a list of unowned records reads as a list of
// certificates and not of addresses.
func findingDisplayName(finding store.DiscoveryFinding, meta map[string]any) string {
	if name := firstNonEmpty(metadataString(meta, "display_name"), metadataString(meta, "principal")); name != "" {
		return name
	}
	if subject := strings.TrimPrefix(metadataString(meta, "subject"), "CN="); subject != "" && finding.Kind == "x509_certificate" && finding.Ref != "" {
		return subject + " at " + finding.Ref
	}
	// An SSH key's comment is what its host's user wrote. It helps to tell whose key it
	// is, and it proves nothing about who holds it.
	if comment := metadataString(meta, "comment"); comment != "" && finding.Kind == "ssh_key" {
		return finding.Ref + " (comment: " + comment + ")"
	}
	return finding.Ref
}

func metadataString(meta map[string]any, key string) string {
	if value, ok := meta[key].(string); ok {
		return strings.TrimSpace(value)
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// nhiFindingStatus is a finding's triage status as the posture reads it now
// (A106): an acceptance past its expiry, and a remediation seen again after
// its fix, are open again before the sweep or an operator records it.
func nhiFindingStatus(f store.DiscoveryFinding, now time.Time) string {
	switch discovery.TriageStatus(f.TriageStatus) {
	case discovery.TriageRemediated, discovery.TriageAcceptedRisk:
		if findingResolution(f, now) == "" {
			return string(discovery.TriageUnmanaged)
		}
	}
	return f.TriageStatus
}
