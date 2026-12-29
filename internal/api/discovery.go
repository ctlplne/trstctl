// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	googleuuid "github.com/google/uuid"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/cbom/coverage"
	"trstctl.com/trstctl/internal/cloudentitlements/assessment"
	"trstctl.com/trstctl/internal/cloudentitlements/azureiam"
	"trstctl.com/trstctl/internal/cloudentitlements/gcpiam"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/discovery"
	adcsdiscovery "trstctl.com/trstctl/internal/discovery/adcs"
	"trstctl.com/trstctl/internal/discovery/apikey"
	"trstctl.com/trstctl/internal/discovery/cloudsecret"
	"trstctl.com/trstctl/internal/discovery/compromise"
	"trstctl.com/trstctl/internal/discovery/driftplan"
	"trstctl.com/trstctl/internal/discovery/k8stls"
	"trstctl.com/trstctl/internal/discovery/nhi"
	"trstctl.com/trstctl/internal/discovery/nhibehavior"
	"trstctl.com/trstctl/internal/discovery/oauthgrant"
	"trstctl.com/trstctl/internal/discovery/segmentscan"
	"trstctl.com/trstctl/internal/discovery/serviceaccount"
	"trstctl.com/trstctl/internal/discovery/sourcecatalog"
	"trstctl.com/trstctl/internal/inputtext"
	"trstctl.com/trstctl/internal/inspectiondiscovery"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pamsignin"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/sshcollection"
	"trstctl.com/trstctl/internal/store"
)

type discoverySourceRequest struct {
	Kind   string          `json:"kind"`
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

const reservedAgentDiscoveryReason = "agent inventory sources are created by authenticated agent reports, not generic discovery declarations"

func reservedProductDiscoveryDeclaration(kind, name string) (string, bool) {
	if strings.TrimSpace(kind) == "agent" {
		return reservedAgentDiscoveryReason, true
	}
	if namespace, ok := sourcecatalog.ReservedNamespaceForName(name); ok {
		if namespace.Prefix == sourcecatalog.AgentSourcePrefix {
			return reservedAgentDiscoveryReason, true
		}
		return fmt.Sprintf("%s names are reserved for %s; configure the source through its product workflow", namespace.Prefix, namespace.Producer), true
	}
	return "", false
}

type discoverySourceResponse struct {
	ID                    string          `json:"id"`
	TenantID              string          `json:"tenant_id"`
	Kind                  string          `json:"kind"`
	Name                  string          `json:"name"`
	Config                json.RawMessage `json:"config"`
	PreparationAuthorized bool            `json:"preparation_authorized,omitempty"`
	CreatedAt             time.Time       `json:"created_at"`
	UpdatedAt             time.Time       `json:"updated_at"`
}

type discoveryPlanPreviewResponse struct {
	Kind                  string   `json:"kind"`
	Ready                 bool     `json:"ready"`
	Execution             string   `json:"execution"`
	Protocol              string   `json:"protocol,omitempty"`
	ConnectionOrigin      string   `json:"connection_origin"`
	Segment               string   `json:"segment,omitempty"`
	NormalizedTargets     []string `json:"normalized_targets,omitempty"`
	NormalizedTargetCount int      `json:"normalized_target_count"`
	PreviewTruncated      bool     `json:"preview_truncated"`
	ExcludedTargetCount   int      `json:"excluded_target_count"`
	AppliedExclusions     []string `json:"applied_exclusions,omitempty"`
	ChildJobCount         int      `json:"child_job_count"`
	Concurrency           int      `json:"concurrency"`
	QueueDepth            int      `json:"queue_depth"`
	EstimatedUpperSeconds int      `json:"estimated_upper_seconds"`
	Permission            string   `json:"permission"`
	DataHandling          string   `json:"data_handling"`
	SideEffects           bool     `json:"side_effects"`
	BlockedReasons        []string `json:"blocked_reasons"`
}

// listDiscoveryCapabilities serves the exact typed configuration contract used
// by the console and CLI. It is process capability metadata, but remains behind
// discovery:read so anonymous callers cannot fingerprint the enabled product.
func (a *API) listDiscoveryCapabilities(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.tenant(r); !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	a.writeJSON(w, http.StatusOK, sourcecatalog.All())
}

// previewDiscoveryPlan is a state-free server oracle for the exact scope the
// candidate would accept. The browser does not recreate segment, relay, range,
// exclusion, or provider policy decisions locally.
func (a *API) previewDiscoveryPlan(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req discoverySourceRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	preview, err := a.discoveryPlanPreview(r.Context(), tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

// preflightDiscoverySource recomputes execution readiness from the saved source
// and current tenant infrastructure. It performs no scan and writes no state.
// discoveryUUIDPathID reads a uuid path parameter, writing a 400 problem when it
// is malformed so a bad id is an explicit bad request, not an internal error
// from a uuid-typed query. An absent-but-valid id still reaches the store and
// returns 404.
func (a *API) discoveryUUIDPathID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if _, err := googleuuid.Parse(id); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "id must be a valid UUID"))
		return "", false
	}
	return id, true
}

func (a *API) preflightDiscoverySource(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	id, ok := a.discoveryUUIDPathID(w, r)
	if !ok {
		return
	}
	source, err := a.store.GetDiscoverySource(r.Context(), tenantID, id)
	if err != nil {
		a.writeError(w, err)
		return
	}
	preview, err := a.discoveryPlanPreview(r.Context(), tenantID, discoverySourceRequest{
		Kind: source.Kind, Name: source.Name, Config: source.Config,
	})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, preview)
}

func (a *API) discoveryPlanPreview(ctx context.Context, tenantID string, req discoverySourceRequest) (discoveryPlanPreviewResponse, error) {
	const previewTargetLimit = 100

	if strings.TrimSpace(req.Name) == "" {
		req.Name = "Discovery plan preview"
	}
	cfg, err := validateDiscoverySourceRequest(req)
	if err != nil {
		return discoveryPlanPreviewResponse{}, err
	}
	if err := a.requireDiscoveryCredentialRefsBound(tenantID, strings.TrimSpace(req.Kind), cfg); err != nil {
		return discoveryPlanPreviewResponse{}, err
	}
	capability, _ := sourcecatalog.Find(strings.TrimSpace(req.Kind))
	preview := discoveryPlanPreviewResponse{
		Kind: req.Kind, Ready: true, Execution: capability.Execution, ConnectionOrigin: capability.Execution,
		Permission: capability.Permission, DataHandling: capability.DataHandling,
		SideEffects: false, BlockedReasons: []string{}, AppliedExclusions: []string{},
		ChildJobCount: 1,
	}
	if reason, reserved := reservedProductDiscoveryDeclaration(req.Kind, req.Name); reserved {
		preview.Ready = false
		preview.ChildJobCount = 0
		preview.BlockedReasons = append(preview.BlockedReasons, reason)
		return preview, nil
	}
	if existing, err := a.store.GetDiscoverySourceByName(ctx, tenantID, strings.TrimSpace(req.Name)); err == nil {
		if existing.Kind != strings.TrimSpace(req.Kind) {
			preview.Ready = false
			preview.ChildJobCount = 0
			preview.BlockedReasons = append(preview.BlockedReasons, "source name is already bound to a different discovery source kind")
			return preview, nil
		}
	} else if !store.IsNotFound(err) {
		return discoveryPlanPreviewResponse{}, err
	}

	if cloudSourceKinds[req.Kind] {
		var declared struct {
			Providers []cloudSourceEndpoints `json:"providers"`
		}
		if json.Unmarshal(cfg, &declared) == nil {
			if blockers := cloudEndpointBlockers(declared.Providers); len(blockers) > 0 {
				preview.Ready = false
				preview.BlockedReasons = append(preview.BlockedReasons, blockers...)
			}
		}
	}

	if req.Kind == azureiam.SourceKind {
		config, err := azureiam.DecodeConfig(cfg)
		if err != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if config.AllowPrivateEndpoint {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return discoveryPlanPreviewResponse{}, err
			}
		}
		preview.Protocol = "Azure Graph and ARM read APIs; optional beta workload sign-ins"
		preview.NormalizedTargetCount = len(config.PrincipalIDs)
		preview.NormalizedTargets = append([]string(nil), config.PrincipalIDs...)
		if len(preview.NormalizedTargets) > previewTargetLimit {
			preview.NormalizedTargets = preview.NormalizedTargets[:previewTargetLimit]
			preview.PreviewTruncated = true
		}
		preview.Concurrency = 1
		preview.QueueDepth = 256
		preview.EstimatedUpperSeconds = 300
	}
	if req.Kind == gcpiam.SourceKind {
		config, err := gcpiam.DecodeConfig(cfg)
		if err != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if config.AllowPrivateEndpoint {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return discoveryPlanPreviewResponse{}, err
			}
		}
		preview.Protocol = "GCP IAM, Resource Manager and optional Cloud Logging read APIs"
		preview.NormalizedTargetCount = len(config.ServiceAccounts)
		preview.NormalizedTargets = append([]string(nil), config.ServiceAccounts...)
		if len(preview.NormalizedTargets) > previewTargetLimit {
			preview.NormalizedTargets = preview.NormalizedTargets[:previewTargetLimit]
			preview.PreviewTruncated = true
		}
		preview.Concurrency = 1
		preview.QueueDepth = 256
		preview.EstimatedUpperSeconds = 300
	}
	if req.Kind == assessment.SourceKind {
		config, err := assessment.DecodeSource(cfg)
		if err != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if config.AllowPrivateEndpoint {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return discoveryPlanPreviewResponse{}, err
			}
		}
		preview.Protocol = "AWS IAM read-only query API"
		preview.NormalizedTargetCount = len(config.Principals)
		for _, principal := range config.Principals {
			preview.NormalizedTargets = append(preview.NormalizedTargets, string(principal.Kind)+":"+principal.Name)
		}
		if len(preview.NormalizedTargets) > previewTargetLimit {
			preview.NormalizedTargets = preview.NormalizedTargets[:previewTargetLimit]
			preview.PreviewTruncated = true
		}
		preview.Concurrency = 1
		preview.QueueDepth = 256
		preview.EstimatedUpperSeconds = 300
	}
	if req.Kind == "ct_log" {
		var raw ctMonitoringSourceConfig
		if err := json.Unmarshal(cfg, &raw); err != nil {
			return discoveryPlanPreviewResponse{}, errStatus(http.StatusBadRequest, "CT monitoring config must be valid JSON")
		}
		normalized, err := ctMonitoringConfigFromRequest(ctMonitoringRequest{
			Logs:                 raw.Logs,
			WatchedDomains:       raw.WatchedDomains,
			MaxBatch:             raw.MaxBatch,
			AllowPrivateEndpoint: raw.AllowPrivateEndpoint,
			PrivateEgressCIDRs:   raw.PrivateEgressCIDRs,
			CABundlePEM:          raw.CABundlePEM,
		}, a.ctLogLoopbackHTTPForTests)
		if err != nil {
			return discoveryPlanPreviewResponse{}, err
		}
		privateEgress, err := a.discoveryPrivateEgressRequested(cfg)
		if err != nil {
			return discoveryPlanPreviewResponse{}, err
		}
		if privateEgress {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return discoveryPlanPreviewResponse{}, err
			}
		}
		preview.Protocol = "RFC 6962"
		preview.NormalizedTargets = make([]string, 0, len(normalized.WatchedDomains)+len(normalized.Logs))
		for _, domain := range normalized.WatchedDomains {
			preview.NormalizedTargets = append(preview.NormalizedTargets, ctWatchedTarget(domain))
		}
		for _, logURL := range normalized.Logs {
			preview.NormalizedTargets = append(preview.NormalizedTargets, "log:"+logURL)
		}
		preview.NormalizedTargetCount = len(preview.NormalizedTargets)
		preview.ChildJobCount = len(normalized.Logs)
		preview.Concurrency = 1
		preview.QueueDepth = 256
		// Each child job performs one bounded RFC 6962 checkpoint poll. This is
		// an upper planning estimate, not a promise that a public log responds.
		preview.EstimatedUpperSeconds = len(normalized.Logs) * 10
	}
	if req.Kind == "network" || req.Kind == "ssh" {
		intent, resolveErr := segmentscan.Resolve(req.Kind, cfg)
		if resolveErr != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
		segment, segmentErr := a.store.GetDiscoverySegmentByName(ctx, tenantID, intent.Segment)
		if segmentErr != nil {
			message := "declared segment could not be read"
			if store.IsNotFound(segmentErr) {
				message = "segment must be declared before previewing a network or SSH source"
			}
			return discoveryPlanPreviewResponse{}, errStatus(http.StatusBadRequest, message)
		}
		if segment.Excluded {
			return discoveryPlanPreviewResponse{}, errStatus(http.StatusBadRequest, "an excluded segment cannot back an executable discovery source")
		}
		if scopeErr := segmentscan.ValidateDeclaredSegment(intent, segment.Ranges); scopeErr != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, scopeErr)
		}
		readiness, relayErr := a.orch.DiscoveryNetworkRelayReadiness(ctx, tenantID, intent.RequiredAgentID)
		if relayErr != nil {
			return discoveryPlanPreviewResponse{}, relayErr
		}
		preview.Protocol = intent.Mode
		preview.Ready = readiness.Ready
		preview.ConnectionOrigin = readiness.ConnectionOrigin
		if !readiness.Ready {
			preview.BlockedReasons = append(preview.BlockedReasons, readiness.BlockedReason)
		}
		if blocker := discoveryLiteralAddressBlocker(intent); blocker != "" {
			preview.Ready = false
			preview.BlockedReasons = append(preview.BlockedReasons, blocker)
		}
		preview.Segment = intent.Segment
		preview.NormalizedTargetCount = len(intent.Targets)
		preview.NormalizedTargets = append([]string(nil), intent.Targets...)
		if len(preview.NormalizedTargets) > previewTargetLimit {
			preview.NormalizedTargets = preview.NormalizedTargets[:previewTargetLimit]
			preview.PreviewTruncated = true
		}
		preview.ExcludedTargetCount = intent.ExcludedTargets
		preview.AppliedExclusions = append([]string(nil), intent.AppliedExclusions...)
		preview.Concurrency = 16
		preview.QueueDepth = 256
		// One bounded handshake attempt can consume roughly ten seconds. This is
		// a deliberately conservative upper estimate, not a completion promise.
		preview.EstimatedUpperSeconds = ((len(intent.Targets) + preview.Concurrency - 1) / preview.Concurrency) * 10
	}
	if req.Kind == "drift" {
		plan, _, resolveErr := driftplan.ResolveForTenant(cfg, a.driftRoots, tenantID)
		if resolveErr != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
		preview.NormalizedTargetCount = len(plan.NormalizedTargets)
		preview.NormalizedTargets = append([]string(nil), plan.NormalizedTargets...)
		if len(preview.NormalizedTargets) > previewTargetLimit {
			preview.NormalizedTargets = preview.NormalizedTargets[:previewTargetLimit]
			preview.PreviewTruncated = true
		}
		preview.Concurrency = 1
		preview.QueueDepth = 256
	}
	if req.Kind == sshcollection.SourceKind {
		if err := a.previewSSHCollection(ctx, tenantID, cfg, &preview); err != nil {
			return discoveryPlanPreviewResponse{}, err
		}
	}
	if req.Kind == adcsdiscovery.SourceKind {
		intent, resolveErr := adcsdiscovery.ResolveInventoryIntent(cfg)
		if resolveErr != nil {
			return discoveryPlanPreviewResponse{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
		readiness, relayErr := a.orch.DiscoveryNetworkRelayReadinessForJob(ctx, tenantID, intent.RequiredAgentID, intent.JobKind)
		if relayErr != nil {
			return discoveryPlanPreviewResponse{}, relayErr
		}
		preview.Ready = readiness.Ready
		preview.ConnectionOrigin = readiness.ConnectionOrigin
		preview.Concurrency = 1
		preview.QueueDepth = 256
		if intent.EndpointProbe != nil {
			preview.Concurrency = 4
			preview.QueueDepth = adcsdiscovery.MaxEndpointProbePageTargets
			preview.EstimatedUpperSeconds = 90
			preview.DataHandling += " Candidate hostnames and counts are resolved during the queued LDAP read; this preview does not contact the directory. Each run probes at most 24 fixed-path targets and records its next page."
		}
		if !readiness.Ready {
			preview.BlockedReasons = append(preview.BlockedReasons, readiness.BlockedReason)
		}
	}
	return preview, nil
}

// Literal destinations already reveal address-policy failures without a dial.
// Hostnames remain unresolved here: the relay must check DNS answers at connect
// time, and a state-free preview must not make outbound DNS requests.
func discoveryLiteralAddressBlocker(intent segmentscan.Intent) string {
	blocked := 0
	first, remedy := "", ""
	for _, target := range intent.Targets {
		host, _, err := net.SplitHostPort(target)
		if err != nil {
			continue // Resolve has already validated and normalized each target.
		}
		ip := net.ParseIP(host)
		if ip == nil || (intent.AllowLoopback && ip.IsLoopback()) {
			continue
		}
		if !netsec.BlockedIPWithOptions(ip, netsec.BlockedIPOptions{AllowRFC1918: intent.AllowRFC1918}) {
			continue
		}
		blocked++
		if first != "" {
			continue
		}
		first = target
		switch {
		case !netsec.BlockedIPWithOptions(ip, netsec.BlockedIPOptions{AllowRFC1918: true}):
			remedy = "For an authorized RFC1918 target inside this declared segment, explicitly set allow_rfc1918. Other reserved ranges remain blocked."
		case ip.IsLoopback():
			remedy = "Loopback requires explicit allow_loopback for an authorized local diagnostic."
		default:
			remedy = "This reserved range cannot be enabled for discovery; remove it from the scan targets."
		}
	}
	if blocked == 0 {
		return ""
	}
	return fmt.Sprintf("The SSRF guard blocks %d scan targets; first blocked target: %s. %s", blocked, first, remedy)
}

type discoverySegmentRequest struct {
	Name            string   `json:"name"`
	Ranges          []string `json:"ranges"`
	StalenessHours  int      `json:"staleness_hours"`
	Excluded        bool     `json:"excluded"`
	ExclusionReason string   `json:"exclusion_reason"`
}

type discoverySegmentResponse struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Ranges          []string   `json:"ranges"`
	StalenessHours  int        `json:"staleness_hours"`
	Excluded        bool       `json:"excluded"`
	ExclusionReason string     `json:"exclusion_reason"`
	LastSweptAt     *time.Time `json:"last_swept_at,omitempty"`
	LastSweptBy     string     `json:"last_swept_by,omitempty"`
	LastFoundCount  int        `json:"last_found_count"`
	CreatedAt       time.Time  `json:"created_at"`
}

type discoveryScheduleRequest struct {
	SourceID        string `json:"source_id"`
	Name            string `json:"name"`
	IntervalSeconds int    `json:"interval_seconds"`
	Enabled         *bool  `json:"enabled"`
}

type discoveryScheduleResponse struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	SourceID        string     `json:"source_id"`
	Name            string     `json:"name"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type discoveryRunRequest struct {
	SourceID   string `json:"source_id"`
	ScheduleID string `json:"schedule_id"`
	DryRun     bool   `json:"dry_run"`
}

type discoveryRunResponse struct {
	ID                string  `json:"id"`
	TenantID          string  `json:"tenant_id"`
	SourceID          string  `json:"source_id"`
	ScheduleID        *string `json:"schedule_id,omitempty"`
	RetryOfRunID      string  `json:"retry_of_run_id,omitempty"`
	Status            string  `json:"status"`
	DryRun            bool    `json:"dry_run"`
	RequestedBy       string  `json:"requested_by"`
	Execution         string  `json:"execution"`
	Segment           string  `json:"segment"`
	RequiredAgentRole string  `json:"required_agent_role"`
	RequiredAgentID   string  `json:"required_agent_id"`
	ExecutedByAgentID string  `json:"executed_by_agent_id"`
	Targets           int     `json:"targets"`
	Discovered        int     `json:"discovered"`
	Failed            int     `json:"failed"`
	Rejected          int     `json:"rejected"`
	Blocked           int     `json:"blocked"`
	Error             string  `json:"error"`
	// WaitingFor says what a queued run waits for and what to do about it. It is present
	// only while a run waits for an agent to claim it.
	WaitingFor  string     `json:"waiting_for,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	// TargetResults names every assigned target's outcome for network, SSH and
	// cloud-provider runs, and each Kubernetes TLS resource a run could not
	// deliver to (empty for runs recorded before per-target outcomes and for
	// CT-log monitoring, which has its own per-log view).
	TargetResults  []discoveryTargetResultResponse `json:"target_results"`
	AccountChanges *store.CAAccountComparison      `json:"account_changes,omitempty"`
}

type discoveryTargetResultResponse struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

type discoveryFindingResponse struct {
	ID                string          `json:"id"`
	TenantID          string          `json:"tenant_id"`
	RunID             string          `json:"run_id"`
	SourceID          string          `json:"source_id"`
	Kind              string          `json:"kind"`
	Ref               string          `json:"ref"`
	Provenance        string          `json:"provenance"`
	Fingerprint       string          `json:"fingerprint"`
	RiskScore         int             `json:"risk_score"`
	Metadata          json.RawMessage `json:"metadata"`
	DiscoveredAt      time.Time       `json:"discovered_at"`
	TriageStatus      string          `json:"triage_status"`
	ManagedIdentityID *string         `json:"managed_identity_id,omitempty"`
	TriageActor       string          `json:"triage_actor,omitempty"`
	TriageReason      string          `json:"triage_reason,omitempty"`
	TriagedAt         *time.Time      `json:"triaged_at,omitempty"`
	FirstSeenAt       time.Time       `json:"first_seen_at"`
	LastSeenAt        time.Time       `json:"last_seen_at"`
	SeenCount         int             `json:"seen_count"`
	// A106 resolution, and what it means now: an investigation past its due
	// date is overdue; a remediation seen again after its fix regressed.
	TriageAssignee    string     `json:"triage_assignee,omitempty"`
	TriageDueAt       *time.Time `json:"triage_due_at,omitempty"`
	TriageEvidenceRef string     `json:"triage_evidence_ref,omitempty"`
	RiskAcceptedUntil *time.Time `json:"risk_accepted_until,omitempty"`
	Overdue           bool       `json:"overdue,omitempty"`
	Regressed         bool       `json:"regressed,omitempty"`
	// SecretMove links a leaked-secret finding to the native secret its value
	// moved into (P6).
	SecretMove *discoveryFindingSecretMoveResponse `json:"secret_move,omitempty"`
	// RemovedAt is when the finding's source, which reports its whole
	// inventory each time, last reported without it (P7-L2: an MCP server
	// whose configuration left the host).
	RemovedAt *time.Time `json:"removed_at,omitempty"`
	// SameCertificateSources lists the other sources whose findings hold this same certificate at the
	// same place; each of those findings says so too.
	SameCertificateSources []string `json:"same_certificate_sources,omitempty"`
}

type discoveryFindingTriageRequest struct {
	ExpectedRunID     string   `json:"expected_run_id,omitempty"`
	ManagedIdentityID string   `json:"managed_identity_id,omitempty"`
	Reason            string   `json:"reason,omitempty"`
	Owner             *string  `json:"owner,omitempty"`
	Team              *string  `json:"team,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

func (r discoveryFindingTriageRequest) metadataPatch() json.RawMessage {
	patch := map[string]any{}
	if r.Owner != nil {
		patch["owner"] = strings.TrimSpace(*r.Owner)
	}
	if r.Team != nil {
		patch["team"] = strings.TrimSpace(*r.Team)
	}
	if r.Tags != nil {
		patch["tags"] = cleanDiscoveryFindingTags(r.Tags)
	}
	if len(patch) == 0 {
		return nil
	}
	b, err := json.Marshal(patch)
	if err != nil {
		return nil
	}
	return b
}

func cleanDiscoveryFindingTags(tags []string) []string {
	out := make([]string, 0, len(tags))
	seen := map[string]struct{}{}
	for _, tag := range tags {
		tag = strings.TrimSpace(tag)
		if tag == "" {
			continue
		}
		if _, ok := seen[tag]; ok {
			continue
		}
		seen[tag] = struct{}{}
		out = append(out, tag)
		if len(out) == 16 {
			break
		}
	}
	return out
}

type DiscoveryMonitoring struct {
	RepositoryPath string                      `json:"repository_path"`
	FindingsPath   string                      `json:"findings_path"`
	SourcesPath    string                      `json:"sources_path"`
	SchedulesPath  string                      `json:"schedules_path"`
	RunsPath       string                      `json:"runs_path"`
	Summary        DiscoveryMonitoringSummary  `json:"summary"`
	Sources        []DiscoveryMonitoringSource `json:"sources"`
	NextCursor     string                      `json:"next_cursor"`
	SummaryScope   string                      `json:"summary_scope"`
}

type DiscoveryMonitoringSummary struct {
	SourceCount               int `json:"source_count"`
	ScheduledSourceCount      int `json:"scheduled_source_count"`
	ActiveMonitoringCount     int `json:"active_monitoring_count"`
	RunCount                  int `json:"run_count"`
	CompletedRunCount         int `json:"completed_run_count"`
	FailedRunCount            int `json:"failed_run_count"`
	FindingCount              int `json:"finding_count"`
	OpenFindingCount          int `json:"open_finding_count"`
	CertificateInventoryCount int `json:"certificate_inventory_count"`
}

type DiscoveryMonitoringSource struct {
	SourceID                  string   `json:"source_id"`
	Kind                      string   `json:"kind"`
	Name                      string   `json:"name"`
	ExecutionReady            bool     `json:"execution_ready"`
	ConnectionOrigin          string   `json:"connection_origin"`
	BlockedReasons            []string `json:"blocked_reasons"`
	Scheduled                 bool     `json:"scheduled"`
	ScheduleID                string   `json:"schedule_id"`
	MonitoringIntervalSeconds int      `json:"monitoring_interval_seconds"`
	LastRunID                 string   `json:"last_run_id"`
	LastRunStatus             string   `json:"last_run_status"`
	LastRunError              string   `json:"last_run_error"`
	// LastRunWaitingFor says what a queued last run waits for; empty when it waits for nothing.
	LastRunWaitingFor         string     `json:"last_run_waiting_for,omitempty"`
	LastRunCompletedAt        *time.Time `json:"last_run_completed_at,omitempty"`
	LastDiscoveryAt           *time.Time `json:"last_discovery_at,omitempty"`
	RunCount                  int        `json:"run_count"`
	CompletedRunCount         int        `json:"completed_run_count"`
	FailedRunCount            int        `json:"failed_run_count"`
	FindingCount              int        `json:"finding_count"`
	OpenFindingCount          int        `json:"open_finding_count"`
	CertificateInventoryCount int        `json:"certificate_inventory_count"`
	RepositoryPath            string     `json:"repository_path"`
	FindingsPath              string     `json:"findings_path"`
	UpdatedAt                 time.Time  `json:"updated_at"`
}

// DiscoveryCoverageResponse classifies the tenant's estate into the three
// coverage buckets against the served sources' observability envelopes:
// OBSERVED, OBSERVABLE-UNOBSERVED (with the specific reason and the action
// that closes the gap), and STRUCTURALLY-UNOBSERVABLE (no configured source
// can ever see the class). The counters cover the returned classes.
type DiscoveryCoverageResponse struct {
	GeneratedAt              time.Time                `json:"generated_at"`
	Observed                 int                      `json:"observed"`
	Unobserved               int                      `json:"unobserved"`
	StructurallyUnobservable int                      `json:"structurally_unobservable"`
	Classes                  []DiscoveryCoverageClass `json:"classes"`
	// Segments is coverage measured against what an operator DECLARED they own
	// (epic C3), rather than against what discovery happened to find. It is the
	// only way to report a network nobody has looked at: an inventory built
	// from findings can describe what it found and nothing else.
	Segments []DiscoverySegmentCoverage `json:"segments"`
	// SegmentCoveragePercent is the share of declared, non-excluded segments
	// swept within their own staleness SLO. Excluded segments are left out of
	// both halves rather than counted as covered — an operator who declares a
	// lab out of scope has not thereby observed it.
	SegmentCoveragePercent int `json:"segment_coverage_percent"`
	// Provenance is how much of the certificate inventory has an observation
	// behind it. It is what stops a certificate count reading as an inventory.
	Provenance DiscoveryProvenanceSummary `json:"provenance"`
	// Unknowns is the register of things this deployment cannot see and knows
	// it cannot. Naming them is the entire point of the epic: a coverage number
	// with no denominator is a reassurance, not a measurement.
	Unknowns []DiscoveryUnknown `json:"unknowns"`
}

// DiscoverySegmentCoverage is one declared segment's observation state.
type DiscoverySegmentCoverage struct {
	Name   string   `json:"name"`
	Ranges []string `json:"ranges"`
	// Status is one of: swept (within SLO), stale (swept, but longer ago than
	// this segment's own SLO), never (declared and never swept), excluded
	// (declared out of scope, with a reason).
	Status          string     `json:"status"`
	StalenessHours  int        `json:"staleness_hours"`
	LastSweptAt     *time.Time `json:"last_swept_at,omitempty"`
	LastSweptBy     string     `json:"last_swept_by,omitempty"`
	LastFoundCount  int        `json:"last_found_count,omitempty"`
	ExclusionReason string     `json:"exclusion_reason,omitempty"`
}

// DiscoveryProvenanceSummary counts inventory rows by observation freshness.
type DiscoveryProvenanceSummary struct {
	Total    int `json:"total"`
	Observed int `json:"observed"`
	Stale    int `json:"stale"`
	// NeverObserved rows have no observation at all — typically certificates
	// this control plane issued that nothing has since scanned. Legitimate, and
	// not verified inventory: the row is evidence of an issuance, not of a
	// deployment.
	NeverObserved int `json:"never_observed"`
	// StaleAfterHours is the window this summary was computed against, so the
	// numbers are interpretable without guessing.
	StaleAfterHours int `json:"stale_after_hours"`
}

// DiscoveryUnknown is one named blind spot.
type DiscoveryUnknown struct {
	// Kind distinguishes the reasons, because they need different responses:
	// segment_never_swept, segment_stale, segment_excluded, class_unobservable,
	// inventory_unobserved, source_failed, source_stale, source_never_run,
	// source_time_conflict.
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Detail  string `json:"detail"`
	// Action names what closes the gap, or says plainly that nothing does.
	Action string `json:"action,omitempty"`
}

// DiscoveryCoverageClass is one asset class's computed coverage bucket.
type DiscoveryCoverageClass struct {
	Class          string     `json:"class"`
	Status         string     `json:"status"`
	SourceKinds    []string   `json:"source_kinds,omitempty"`
	ObservedBy     []string   `json:"observed_by,omitempty"`
	LastObservedAt *time.Time `json:"last_observed_at,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Action         string     `json:"action,omitempty"`
}

func (a *API) getDiscoveryCoverage(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	rows, err := a.store.ListDiscoveryCoverage(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	states := make([]coverage.SourceState, 0, len(rows))
	for _, row := range rows {
		kind := row.SourceKind
		// X1: an agent's network-observer reports count as the observer source,
		// and X5: its tls-session-observer reports as the session observer.
		if kind == "agent" && strings.HasSuffix(row.SourceName, ":"+coverage.ObserverKind) {
			kind = coverage.ObserverKind
		}
		if kind == "agent" && strings.HasSuffix(row.SourceName, ":"+coverage.SessionObserverKind) {
			kind = coverage.SessionObserverKind
		}
		states = append(states, coverage.SourceState{
			SourceID: row.SourceID, Kind: kind, Name: row.SourceName,
			LastRunStatus: row.LastRunStatus, LastCompletedAt: row.LastCompletedAt, LastSucceededAt: row.LastSucceededAt,
		})
	}
	rep := coverage.Classify(time.Now().UTC(), states)

	classFilter := strings.TrimSpace(r.URL.Query().Get("class"))
	kindFilter := strings.TrimSpace(r.URL.Query().Get("source_kind"))
	out := DiscoveryCoverageResponse{GeneratedAt: rep.GeneratedAt, Classes: []DiscoveryCoverageClass{}}
	visibleKinds := map[string]bool{}
	for _, c := range rep.Classes {
		if classFilter != "" && string(c.Class) != classFilter {
			continue
		}
		if kindFilter != "" && !sourceKindsContain(c.SourceKinds, kindFilter) {
			continue
		}
		for _, kind := range c.SourceKinds {
			visibleKinds[kind] = true
		}
		out.Classes = append(out.Classes, DiscoveryCoverageClass{
			Class: string(c.Class), Status: string(c.Status), SourceKinds: c.SourceKinds,
			ObservedBy: c.ObservedBy, LastObservedAt: c.LastObservedAt,
			Reason: c.Reason, Action: c.Action,
		})
		switch c.Status {
		case coverage.StatusObserved:
			out.Observed++
		case coverage.StatusUnobserved:
			out.Unobserved++
		case coverage.StatusStructural:
			out.StructurallyUnobservable++
			// A class no configured source can ever see is a permanent blind
			// spot, and belongs in the register beside the temporary ones.
			out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
				Kind: "class_unobservable", Subject: string(c.Class),
				Detail: c.Reason, Action: c.Action,
			})
		}
	}
	for _, g := range rep.SourceGaps {
		if !visibleKinds[g.SourceKind] || (kindFilter != "" && kindFilter != g.SourceKind) {
			continue
		}
		out.Unknowns = append(out.Unknowns, DiscoveryUnknown{Kind: g.Kind, Subject: g.Name, Detail: g.Reason, Action: g.Action})
	}
	a.appendSegmentCoverage(r.Context(), tenantID, &out)
	a.appendCoverageCandidates(r.Context(), tenantID, &out)
	a.appendProvenance(r.Context(), tenantID, &out)
	if out.Segments == nil {
		out.Segments = []DiscoverySegmentCoverage{}
	}
	if out.Unknowns == nil {
		out.Unknowns = []DiscoveryUnknown{}
	}
	a.writeJSON(w, http.StatusOK, out)
}

// appendSegmentCoverage measures declared segments against reality.
//
// Excluded segments are removed from BOTH halves of the percentage rather than
// counted as covered. An operator who declares a lab out of scope has not
// observed it, and a coverage number that rose when somebody excluded something
// would reward exactly the wrong behavior.
func (a *API) appendSegmentCoverage(ctx context.Context, tenantID string, out *DiscoveryCoverageResponse) {
	segments, err := a.store.ListDiscoverySegments(ctx, tenantID)
	if err != nil {
		// A coverage surface that fails closed to "no segments" would report
		// 100% for an estate it could not read. Leave the percentage at its
		// zero value and say why in the register instead.
		out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
			Kind: "segment_read_failed", Subject: "declared segments",
			Detail: "the declared segments could not be read, so segment coverage is not computed",
			Action: "retry; if it persists this is a control-plane fault, not an estate gap",
		})
		return
	}
	now := time.Now().UTC()
	inScope, covered := 0, 0
	for _, seg := range segments {
		row := DiscoverySegmentCoverage{
			Name: seg.Name, Ranges: seg.Ranges, StalenessHours: seg.StalenessHours,
			LastSweptAt: seg.LastSweptAt, LastSweptBy: seg.LastSweptBy,
			LastFoundCount: seg.LastFoundCount, ExclusionReason: seg.ExclusionReason,
		}
		if row.Ranges == nil {
			row.Ranges = []string{}
		}
		switch {
		case seg.Excluded:
			row.Status = "excluded"
			out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
				Kind: "segment_excluded", Subject: seg.Name,
				Detail: "declared out of scope: " + seg.ExclusionReason,
				Action: "remove the exclusion to bring this segment into coverage",
			})
		case seg.LastSweptAt == nil:
			inScope++
			row.Status = "never"
			out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
				Kind: "segment_never_swept", Subject: seg.Name,
				Detail: "declared, and nothing has ever swept it",
				Action: "enroll a network-role agent that can reach it and run a discovery sweep",
			})
		case now.Sub(*seg.LastSweptAt) > time.Duration(seg.StalenessHours)*time.Hour:
			inScope++
			row.Status = "stale"
			out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
				Kind: "segment_stale", Subject: seg.Name,
				Detail: "last swept outside this segment's own " +
					strconv.Itoa(seg.StalenessHours) + "h staleness window",
				Action: "run a discovery sweep, or widen the window if it is wrong",
			})
		default:
			inScope++
			covered++
			row.Status = "swept"
		}
		out.Segments = append(out.Segments, row)
	}
	if inScope > 0 {
		out.SegmentCoveragePercent = covered * 100 / inScope
	}
}

// appendProvenance summarizes how much of the inventory has an observation
// behind it.
func (a *API) appendProvenance(ctx context.Context, tenantID string, out *DiscoveryCoverageResponse) {
	const staleAfterHours = 168
	counts, err := a.store.CertificateProvenance(ctx, tenantID,
		time.Now().UTC().Add(-staleAfterHours*time.Hour))
	if err != nil {
		return
	}
	out.Provenance = DiscoveryProvenanceSummary{
		Total: counts.Total, Observed: counts.Observed, Stale: counts.Stale,
		NeverObserved: counts.NeverObserved, StaleAfterHours: staleAfterHours,
	}
	if counts.NeverObserved > 0 {
		out.Unknowns = append(out.Unknowns, DiscoveryUnknown{
			Kind: "inventory_unobserved", Subject: "certificate inventory",
			Detail: strconv.Itoa(counts.NeverObserved) + " of " + strconv.Itoa(counts.Total) +
				" certificates have no observation behind them — they are evidence of an " +
				"issuance, not of a deployment",
			Action: "run discovery over the networks those certificates should be deployed on",
		})
	}
}

func sourceKindsContain(xs []string, want string) bool {
	for _, x := range xs {
		if x == want {
			return true
		}
	}
	return false
}

// maxListedDiscoverySegments bounds the answer; an operator declares segments one by one.
const maxListedDiscoverySegments = 1000

func (a *API) listDiscoverySegments(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	rows, err := a.store.ListDiscoverySegments(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]discoverySegmentResponse, 0, min(len(rows), maxListedDiscoverySegments))
	for _, row := range rows[:min(len(rows), maxListedDiscoverySegments)] {
		items = append(items, toDiscoverySegmentResponse(row))
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

//trstctl:mutation
func (a *API) createDiscoverySegment(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoverySegmentRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		segment, err := validateDiscoverySegmentRequest(req)
		if err != nil {
			return 0, nil, err
		}
		created, err := a.orch.UpsertDiscoverySegment(ctx, tenantID, segment)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toDiscoverySegmentResponse(created), nil
	})
}

//trstctl:mutation
func (a *API) createDiscoverySource(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoverySourceRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		in, err := a.admitDiscoverySource(ctx, r, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		// A source with the same name is replaced.
		if stored, err := a.store.GetDiscoverySourceByName(ctx, tenantID, in.Name); err == nil {
			err = requireClusterMoveAuthority(ctx, tenantID, stored, in)
			if err != nil {
				return 0, nil, err
			}
		} else if !store.IsNotFound(err) {
			return 0, nil, err
		}
		src, err := a.orch.CreateDiscoverySource(ctx, tenantID, in)
		if err != nil {
			return 0, nil, discoverySourceWriteError(err)
		}
		if err := a.pollNewCTSource(ctx, tenantID, src); err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toDiscoverySourceResponse(src), nil
	})
}

// updateDiscoverySource changes a saved source under the same checks as creating one. A read
// leaves credential references out of the configuration, so a reference that the request does
// not mention is kept; an empty one removes it.
//
//trstctl:mutation
func (a *API) updateDiscoverySource(w http.ResponseWriter, r *http.Request) {
	id, ok := a.discoveryUUIDPathID(w, r)
	if !ok {
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoverySourceRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		stored, err := a.store.GetDiscoverySource(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if strings.TrimSpace(req.Kind) != stored.Kind {
			return 0, nil, errStatus(http.StatusConflict, "the kind of a discovery source cannot change, because its runs and findings belong to it; create a new source for the "+strings.TrimSpace(req.Kind)+" kind")
		}
		if reason, reserved := reservedProductDiscoveryDeclaration(stored.Kind, stored.Name); reserved {
			return 0, nil, errStatus(http.StatusBadRequest, reason)
		}
		if req.Config, err = keepHiddenConfig(stored.Config, req.Config); err != nil {
			return 0, nil, errStatusFrom(http.StatusBadRequest, err)
		}
		in, err := a.admitDiscoverySource(ctx, r, tenantID, req)
		if err != nil {
			return 0, nil, err
		}
		if err := requireClusterMoveAuthority(ctx, tenantID, stored, in); err != nil {
			return 0, nil, err
		}
		in.ID = stored.ID
		src, err := a.orch.UpsertDiscoverySource(ctx, tenantID, in)
		if err != nil {
			return 0, nil, discoverySourceWriteError(err)
		}
		src.CreatedAt = stored.CreatedAt
		if err := a.pollNewCTSource(ctx, tenantID, src); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toDiscoverySourceResponse(src), nil
	})
}

//trstctl:mutation
func (a *API) deleteDiscoverySource(w http.ResponseWriter, r *http.Request) {
	id, ok := a.discoveryUUIDPathID(w, r)
	if !ok {
		return
	}
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		findings := r.URL.Query().Get("findings")
		if findings != "keep" && findings != "delete" {
			return 0, nil, errStatus(http.StatusBadRequest, "say what happens to what the source found: findings=keep or findings=delete")
		}
		if _, err := a.store.GetDiscoverySource(ctx, tenantID, id); err != nil {
			return 0, nil, err
		}
		subject, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		if err := a.orch.DeleteDiscoverySource(ctx, tenantID, projections.DiscoverySourceDeleted{
			ID: id, KeepFindings: findings == "keep", DeletedBy: subject,
		}); err != nil {
			return 0, nil, err
		}
		return http.StatusNoContent, nil, nil
	})
}

func discoverySourceWriteError(err error) error {
	var taken *orchestrator.DiscoverySourceNameTaken
	switch {
	case errors.As(err, &taken):
		return errStatus(http.StatusConflict, "a discovery source with this name already exists with other settings, so nothing was changed; update source "+taken.ID+", or choose another name")
	case errors.Is(err, orchestrator.ErrDiscoverySourceConfigTooLarge):
		return errStatusFrom(http.StatusRequestEntityTooLarge, err)
	case errors.Is(err, orchestrator.ErrDiscoverySourceQuota):
		return errStatusFrom(http.StatusConflict, err)
	}
	return err
}

// keepHiddenConfig copies into the requested configuration each field that a read of the stored
// one leaves out and that the request does not mention. Lists are matched entry by entry, and
// only when their length is unchanged.
func keepHiddenConfig(stored, requested json.RawMessage) (json.RawMessage, error) {
	var was, now any
	if len(requested) == 0 {
		requested = json.RawMessage(`{}`)
	}
	if err := json.Unmarshal(requested, &now); err != nil {
		return nil, errors.New("config must be a JSON object")
	}
	if err := json.Unmarshal(stored, &was); err != nil {
		return requested, nil
	}
	keepHiddenFields(was, now)
	return json.Marshal(now)
}

func keepHiddenFields(was, now any) {
	switch w := was.(type) {
	case map[string]any:
		n, ok := now.(map[string]any)
		if !ok {
			return
		}
		for key, value := range w {
			if _, mentioned := n[key]; mentioned {
				keepHiddenFields(value, n[key])
			} else if hiddenConfigKey(key) {
				n[key] = value
			}
		}
	case []any:
		n, ok := now.([]any)
		if !ok || len(n) != len(w) {
			return
		}
		for i := range w {
			keepHiddenFields(w[i], n[i])
		}
	}
}

// requireClusterMoveAuthority holds another cluster agent of a Kubernetes TLS source to the
// authority of a changed destination: the next renewal of each of its certificates goes there.
func requireClusterMoveAuthority(ctx context.Context, tenantID string, stored, next store.DiscoverySource) error {
	if stored.Kind != k8stls.SourceKind {
		return nil
	}
	before, beforeErr := k8stls.DeliverySettings(stored.Config)
	after, err := k8stls.DeliverySettings(next.Config)
	if err != nil || beforeErr == nil && (before.ClusterAgentID == "" || strings.EqualFold(before.ClusterAgentID, after.ClusterAgentID)) {
		return err
	}
	return requireTargetRepointAuthority(ctx, tenantID)
}

// admitDiscoverySource applies every check that saving a discovery source needs, for a new
// source and for a change to one, and returns what to record.
func (a *API) admitDiscoverySource(ctx context.Context, r *http.Request, tenantID string, req discoverySourceRequest) (store.DiscoverySource, error) {
	cfg, err := validateDiscoverySourceRequest(req)
	if err != nil {
		return store.DiscoverySource{}, err
	}
	if err := a.requireDiscoveryCredentialRefsBound(tenantID, strings.TrimSpace(req.Kind), cfg); err != nil {
		return store.DiscoverySource{}, err
	}
	// A235-L2: an SSH collection key or an AD CS bind password the relay
	// redeems by name; a caller may name only secrets it could read.
	if err := a.requireSecretReferencesRead(ctx, tenantID, "config", secretReferencesIn(cfg)...); err != nil {
		return store.DiscoverySource{}, err
	}
	kind := strings.TrimSpace(req.Kind)
	preparationAuthorized := false
	if kind == k8stls.SourceKind {
		delivery, err := k8stls.DeliverySettings(cfg)
		if err != nil {
			return store.DiscoverySource{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if delivery.ClusterAgentID != "" {
			principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
			if !ok {
				return store.DiscoverySource{}, errStatus(http.StatusUnauthorized, "authenticated principal is required")
			}
			scope := authz.Scope{TenantID: tenantID}
			for _, permission := range []authz.Permission{authz.IdentitiesWrite, authz.ConnectorsWrite} {
				if !principal.Can(permission, scope) {
					return store.DiscoverySource{}, errStatus(http.StatusForbidden, "bound Kubernetes TLS source preparation requires "+string(permission))
				}
				if err := a.checkABAC(ctx, r, principal, permission, scope); err != nil {
					return store.DiscoverySource{}, err
				}
			}
			preparationAuthorized = true
		}
	}
	if kind == "drift" {
		if _, _, resolveErr := driftplan.ResolveForTenant(cfg, a.driftRoots, tenantID); resolveErr != nil {
			return store.DiscoverySource{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
	}
	// Agent inventory sources are created by the mTLS receiver under a
	// deterministic agent: name. Letting a generic tenant declaration claim
	// that name first would block the real host's source/run projection.
	if reason, reserved := reservedProductDiscoveryDeclaration(kind, req.Name); reserved {
		return store.DiscoverySource{}, errStatus(http.StatusBadRequest, reason)
	}
	if kind == "network" || kind == "ssh" {
		intent, resolveErr := segmentscan.Resolve(kind, cfg)
		if resolveErr != nil {
			return store.DiscoverySource{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
		segment, segmentErr := a.store.GetDiscoverySegmentByName(ctx, tenantID, intent.Segment)
		if segmentErr != nil {
			if store.IsNotFound(segmentErr) {
				return store.DiscoverySource{}, errStatus(http.StatusBadRequest, "segment must be declared before creating a network or SSH source")
			}
			return store.DiscoverySource{}, segmentErr
		}
		if segment.Excluded {
			return store.DiscoverySource{}, errStatus(http.StatusBadRequest, "an excluded segment cannot back an executable discovery source")
		}
		if err := segmentscan.ValidateDeclaredSegment(intent, segment.Ranges); err != nil {
			return store.DiscoverySource{}, errStatusFrom(http.StatusBadRequest, err)
		}
		if intent.RequiredAgentID != "" {
			readiness, err := a.orch.DiscoveryNetworkRelayReadiness(ctx, tenantID, intent.RequiredAgentID)
			if err != nil {
				return store.DiscoverySource{}, err
			}
			if !readiness.Ready {
				return store.DiscoverySource{}, errStatus(http.StatusBadRequest, readiness.BlockedReason)
			}
		}
	}
	if kind == inspectiondiscovery.SourceKind {
		if err := a.validateInspectionSource(ctx, tenantID, cfg); err != nil {
			return store.DiscoverySource{}, err
		}
	}
	if kind == sshcollection.SourceKind {
		var preview discoveryPlanPreviewResponse
		if err := a.previewSSHCollection(ctx, tenantID, cfg, &preview); err != nil {
			return store.DiscoverySource{}, err
		}
		if !preview.Ready {
			return store.DiscoverySource{}, errStatus(http.StatusBadRequest, strings.Join(preview.BlockedReasons, "; "))
		}
	}
	if kind == adcsdiscovery.SourceKind {
		intent, resolveErr := adcsdiscovery.ResolveInventoryIntent(cfg)
		if resolveErr != nil {
			return store.DiscoverySource{}, errStatusFrom(http.StatusBadRequest, resolveErr)
		}
		if intent.RequiredAgentID != "" {
			agent, agentErr := a.store.GetAgent(ctx, tenantID, intent.RequiredAgentID)
			if agentErr != nil {
				return store.DiscoverySource{}, errStatus(http.StatusBadRequest, "relay_agent_id must name an enrolled tenant agent")
			}
			if agent.Status == "offboarded" || !sourceKindsContain(agent.Roles, adcsdiscovery.RequiredRoleNetwork) {
				return store.DiscoverySource{}, errStatus(http.StatusBadRequest, "relay_agent_id must name an active network-role agent")
			}
		}
	}
	if kind == "ct_log" {
		if err := validateCTLogSourceURLs(cfg, a.ctLogLoopbackHTTPForTests); err != nil {
			return store.DiscoverySource{}, err
		}
	}
	privateEgress, err := a.discoveryPrivateEgressRequested(cfg)
	if err != nil {
		return store.DiscoverySource{}, err
	}
	if privateEgress {
		if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
			return store.DiscoverySource{}, err
		}
	}
	return store.DiscoverySource{Kind: kind, Name: strings.TrimSpace(req.Name), Config: cfg, PreparationAuthorized: preparationAuthorized}, nil
}

func (a *API) listDiscoverySources(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListDiscoverySourcesPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]discoverySourceResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toDiscoverySourceResponse(row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

//trstctl:mutation
func (a *API) createDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoveryScheduleRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.SourceID == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "source_id is required")
		}
		if strings.TrimSpace(req.Name) == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "name is required")
		}
		if req.IntervalSeconds <= 0 {
			return 0, nil, errStatus(http.StatusBadRequest, "interval_seconds must be greater than zero")
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		sched, err := a.orch.UpsertDiscoverySchedule(ctx, tenantID, store.DiscoverySchedule{
			SourceID: req.SourceID, Name: req.Name, IntervalSeconds: req.IntervalSeconds, Enabled: enabled,
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toDiscoveryScheduleResponse(sched), nil
	})
}

func (a *API) listDiscoverySchedules(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListDiscoverySchedulesPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]discoveryScheduleResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toDiscoveryScheduleResponse(row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if _, err := googleuuid.Parse(r.PathValue("id")); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "schedule id must be a valid UUID"))
		return
	}
	schedule, err := a.store.GetDiscoverySchedule(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, toDiscoveryScheduleResponse(schedule))
}

//trstctl:mutation
func (a *API) pauseDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.controlDiscoverySchedule(w, r, idempotencyKey, "pause")
}

//trstctl:mutation
func (a *API) resumeDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.controlDiscoverySchedule(w, r, idempotencyKey, "resume")
}

//trstctl:mutation
func (a *API) retireDiscoverySchedule(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.controlDiscoverySchedule(w, r, idempotencyKey, "retire")
}

func (a *API) controlDiscoverySchedule(w http.ResponseWriter, r *http.Request, idempotencyKey, action string) {
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, body, err := mutationRequestBinding(r, principal)
	defer secret.Wipe(body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateDurableBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		if _, err := googleuuid.Parse(r.PathValue("id")); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "schedule id must be a valid UUID")
		}
		schedule, err := a.orch.ControlDiscoverySchedule(ctx, tenantID, r.PathValue("id"), action, idempotencyKey, binding)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toDiscoveryScheduleResponse(schedule), nil
	})
}

//trstctl:mutation
func (a *API) startDiscoveryRun(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoveryRunRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.SourceID == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "source_id is required")
		}
		var scheduleID *string
		if req.ScheduleID != "" {
			scheduleID = &req.ScheduleID
		}
		// Per-feature telemetry (COVER-009): time the served discovery-run enqueue and
		// record a non-sensitive feature/action/outcome signal (no source/tenant labels).
		start := time.Now()
		run, err := a.orch.QueueDiscoveryRun(ctx, tenantID, store.DiscoveryRun{
			SourceID: req.SourceID, ScheduleID: scheduleID, DryRun: req.DryRun,
		})
		a.observeFeature("discovery", "start_run", start, err)
		if errors.Is(err, orchestrator.ErrDiscoveryRelayUnavailable) {
			return 0, nil, errStatus(http.StatusConflict, discoveryRelayUnavailableDetail(err, false))
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, a.discoveryRunWithWaiting(ctx, tenantID, run), nil
	})
}

// runWeakKeyAudit queues the tenant's weak-key audit now (AUD-O1). The
// control plane runs it as a discovery run on the product's own weak-key
// audit source, within the audit's bound; an audit already queued or running
// is the answer instead of a second one.
//
//trstctl:mutation
func (a *API) runWeakKeyAudit(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		start := time.Now()
		run, _, err := a.orch.QueueWeakKeyAudit(ctx, tenantID)
		a.observeFeature("discovery", "weak_key_audit_run", start, err)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusAccepted, a.discoveryRunWithWaiting(ctx, tenantID, run), nil
	})
}

// discoveryRetryRefusal says why this run cannot be retried, or nil. The check before an
// assistant's request uses it too.
func discoveryRetryRefusal(run store.DiscoveryRun) error {
	switch run.Status {
	case "failed", "partial":
		// Recoverable terminal outcomes intentionally create a new run. The old
		// row and its immutable completion event remain the failure evidence.
		return nil
	case "queued", "running":
		return errStatus(http.StatusConflict, "This discovery run is still active. Wait for its terminal result before retrying.")
	case "succeeded":
		return errStatus(http.StatusConflict, "This discovery run succeeded. Start a new run from the source if you want a fresh scan.")
	default:
		return errStatus(http.StatusConflict, "This discovery run does not have a recoverable terminal result.")
	}
}

//trstctl:mutation
func (a *API) retryDiscoveryRun(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if _, uerr := googleuuid.Parse(r.PathValue("id")); uerr != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "id must be a valid UUID")
		}
		original, err := a.store.GetDiscoveryRun(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if err := discoveryRetryRefusal(original); err != nil {
			return 0, nil, err
		}
		run, err := a.orch.QueueDiscoveryRun(ctx, tenantID, store.DiscoveryRun{
			SourceID: original.SourceID, ScheduleID: original.ScheduleID, RetryOfRunID: original.ID,
			DryRun: original.DryRun,
		})
		if errors.Is(err, orchestrator.ErrDiscoveryRelayUnavailable) {
			return 0, nil, errStatus(http.StatusConflict, discoveryRelayUnavailableDetail(err, true))
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, a.discoveryRunWithWaiting(ctx, tenantID, run), nil
	})
}

func discoveryRelayUnavailableDetail(err error, recovery bool) string {
	detail := strings.TrimSpace(strings.TrimPrefix(err.Error(), orchestrator.ErrDiscoveryRelayUnavailable.Error()+":"))
	if detail != "" && detail != err.Error() {
		if recovery {
			return "Recovery is blocked. " + detail + " Then retry again with a new Idempotency-Key."
		}
		return detail
	}
	if recovery {
		return "Recovery is blocked because no network relay can claim this scan. Enroll or restore a network-role agent, then retry again with a new Idempotency-Key."
	}
	return "No network relay can claim this scan. Enroll an agent with the network role, then retry."
}

func (a *API) getDiscoveryRun(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	id, ok := a.discoveryUUIDPathID(w, r)
	if !ok {
		return
	}
	run, err := a.store.GetDiscoveryRun(r.Context(), tenantID, id)
	if err != nil {
		a.writeError(w, err)
		return
	}
	response := a.discoveryRunWithWaiting(r.Context(), tenantID, run)
	if cursor := r.URL.Query().Get("account_changes_after"); r.URL.Query().Has("account_changes_after") {
		after, err := strconv.ParseInt(cursor, 10, 64)
		if err != nil || after < 0 {
			a.writeError(w, errStatus(http.StatusBadRequest, "account_changes_after must be a non-negative order ID, or 0 for the first page"))
			return
		}
		comparison, err := a.store.CompareCAAccountRun(r.Context(), tenantID, id, after)
		if err != nil {
			a.writeError(w, err)
			return
		}
		response.AccountChanges = &comparison
	}
	a.writeJSON(w, http.StatusOK, response)
}

func (a *API) listDiscoveryRuns(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	order := r.URL.Query().Get("order")
	if order != "" && order != "id" && order != "recent" {
		a.writeError(w, errStatus(http.StatusBadRequest, "order must be id or recent"))
		return
	}
	var limit int
	var after string
	var err error
	if order == "recent" {
		limit, err = pageLimit(r)
		after = store.ZeroUUID
		if err == nil && r.URL.Query().Get("cursor") != "" {
			after, err = decodeDiscoveryRecentCursor(r.URL.Query().Get("cursor"))
		}
	} else {
		limit, after, err = a.pageParams(r)
	}
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	var rows []store.DiscoveryRun
	if order == "recent" {
		rows, err = a.store.ListDiscoveryRunsRecentPage(r.Context(), tenantID, after, limit)
	} else {
		rows, err = a.store.ListDiscoveryRunsPage(r.Context(), tenantID, after, limit)
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]discoveryRunResponse, 0, len(rows))
	waiting := a.relayWaiting(r.Context(), tenantID)
	for _, row := range rows {
		item := toDiscoveryRunResponse(row)
		item.WaitingFor = waiting(row)
		items = append(items, item)
	}
	next := ""
	if len(rows) == limit {
		if order == "recent" {
			next = encodeDiscoveryRecentCursor(rows[len(rows)-1].ID)
		} else {
			next = encodeCursor(rows[len(rows)-1].ID)
		}
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func encodeDiscoveryRecentCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("recent:" + id))
}

func decodeDiscoveryRecentCursor(cursor string) (string, error) {
	if len(cursor) > 128 {
		return "", errors.New("invalid cursor")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || !strings.HasPrefix(string(raw), "recent:") {
		return "", errors.New("invalid cursor")
	}
	id := strings.TrimPrefix(string(raw), "recent:")
	parsed, err := googleuuid.Parse(id)
	if err != nil || parsed.String() != id {
		return "", errors.New("invalid cursor")
	}
	return id, nil
}

func (a *API) listDiscoveryMonitoring(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListDiscoveryMonitoringSourcesPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := DiscoveryMonitoring{
		RepositoryPath: "/api/v1/certificates",
		FindingsPath:   "/api/v1/discovery/findings",
		SourcesPath:    "/api/v1/discovery/sources",
		SchedulesPath:  "/api/v1/discovery/schedules",
		RunsPath:       "/api/v1/discovery/runs",
		Sources:        make([]DiscoveryMonitoringSource, 0, len(rows)),
		SummaryScope:   "page",
	}
	for _, row := range rows {
		item := toDiscoveryMonitoringSource(row)
		if len(row.Config) == 0 {
			item.ConnectionOrigin = "Legacy source configuration exceeds the 64 KiB admission limit"
			item.BlockedReasons = []string{"Reduce this source configuration to 64 KiB or less before starting a run."}
		} else if preview, previewErr := a.discoveryPlanPreview(r.Context(), tenantID, discoverySourceRequest{
			Kind: row.Kind, Name: row.Name, Config: row.Config,
		}); previewErr != nil {
			item.ConnectionOrigin = "Source prerequisites could not be validated"
			item.BlockedReasons = []string{"Open this source and review its exact configuration before starting a run."}
		} else {
			item.ExecutionReady = preview.Ready
			item.ConnectionOrigin = preview.ConnectionOrigin
			item.BlockedReasons = append([]string(nil), preview.BlockedReasons...)
		}
		if row.LastRunStatus == "queued" {
			if run, runErr := a.store.GetDiscoveryRun(r.Context(), tenantID, row.LastRunID); runErr == nil {
				item.LastRunWaitingFor = a.relayWaiting(r.Context(), tenantID)(run)
			}
		}
		out.Sources = append(out.Sources, item)
		out.Summary.SourceCount++
		if item.Scheduled {
			out.Summary.ScheduledSourceCount++
		}
		if discoveryMonitoringActive(item) {
			out.Summary.ActiveMonitoringCount++
		}
		out.Summary.RunCount += item.RunCount
		out.Summary.CompletedRunCount += item.CompletedRunCount
		out.Summary.FailedRunCount += item.FailedRunCount
		out.Summary.FindingCount += item.FindingCount
		out.Summary.OpenFindingCount += item.OpenFindingCount
		out.Summary.CertificateInventoryCount += item.CertificateInventoryCount
	}
	if len(rows) == limit {
		out.NextCursor = encodeCursor(rows[len(rows)-1].SourceID)
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) listDiscoveryFindings(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, filter, err := discoveryFindingPage(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	wantTotals, err := discoveryTotalsRequested(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListDiscoveryFindingsFiltered(r.Context(), tenantID, filter, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]discoveryFindingResponse, 0, len(rows))
	for _, row := range rows {
		items = append(items, toDiscoveryFindingResponse(row))
	}
	if err := a.withSecretMoves(r.Context(), tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.withRemovedFromSource(r.Context(), tenantID, rows, items); err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.withSameCertificateSources(r.Context(), tenantID, items); err != nil {
		a.writeError(w, err)
		return
	}
	next := ""
	if len(rows) == limit {
		next = encodeFindingCursor(filter.Order, rows[len(rows)-1].ID)
	}
	out := discoveryFindingListResponse{Items: items, NextCursor: next}
	if wantTotals {
		totals, err := a.store.DiscoveryFindingTotals(r.Context(), tenantID, filter)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.Totals = &discoveryFindingTotalsResponse{
			Findings: totals.Findings, Unmanaged: totals.Unmanaged, HighRisk: totals.HighRisk, Kinds: totals.Kinds, Drift: totals.Drift,
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

// discoveryFindingTotalsResponse counts every finding the list's filters
// match, whatever page the reader is on.
type discoveryFindingTotalsResponse struct {
	Findings  int `json:"findings"`
	Unmanaged int `json:"unmanaged"`
	HighRisk  int `json:"high_risk"`
	Kinds     int `json:"kinds"`
	Drift     int `json:"drift"`
}

type discoveryFindingListResponse struct {
	Items      any                             `json:"items"`
	NextCursor string                          `json:"next_cursor"`
	Totals     *discoveryFindingTotalsResponse `json:"totals,omitempty"`
}

// discoveryTotalsRequested reads totals=true. Only a first page carries
// totals, so a cursor makes the request a later page and drops them.
func discoveryTotalsRequested(r *http.Request) (bool, error) {
	q := r.URL.Query()
	switch q.Get("totals") {
	case "":
		return false, nil
	case "true":
		return q.Get("cursor") == "", nil
	case "false":
		return false, nil
	}
	return false, errors.New("totals must be true or false")
}

//trstctl:mutation
func (a *API) claimDiscoveryFinding(w http.ResponseWriter, r *http.Request) {
	if err := a.checkReviewedAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, body, err := mutationRequestBinding(r, principal)
	defer secret.Wipe(body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var req discoveryFindingTriageRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	id := r.PathValue("id")
	if _, err := googleuuid.Parse(id); err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "id must be a valid UUID"))
		return
	}
	var identity *string
	if selected := strings.TrimSpace(req.ManagedIdentityID); selected != "" {
		identity = &selected
	}
	if req.ExpectedRunID != "" {
		tenantID, _ := a.tenant(r)
		actor, _ := r.Context().Value(principalCtxKey).(authz.Principal)
		if !actor.Can(authz.IdentitiesRead, authz.Scope{TenantID: tenantID}) {
			a.writeError(w, errStatus(http.StatusForbidden, "reviewing a finding against a managed identity requires identities:read"))
			return
		}
		if !validUUIDText(req.ExpectedRunID) || identity == nil || strings.TrimSpace(req.Reason) == "" {
			a.writeError(w, errStatus(http.StatusBadRequest, "a reviewed claim requires the observed run, managed identity and reason"))
			return
		}
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		var f store.DiscoveryFinding
		var err error
		if req.ExpectedRunID == "" {
			f, err = a.orch.ClaimDiscoveryFinding(ctx, tenantID, id, identity, req.Reason, req.metadataPatch())
		} else {
			f, err = a.claimPresentFinding(ctx, tenantID, id, identity, req)
		}
		if err != nil {
			return 0, nil, discoveryTriageError(err)
		}
		return http.StatusOK, toDiscoveryFindingResponse(f), nil
	})
}

func (a *API) claimPresentFinding(ctx context.Context, tenantID, id string, identity *string, req discoveryFindingTriageRequest) (store.DiscoveryFinding, error) {
	observed, err := a.store.GetDiscoveryFinding(ctx, tenantID, id)
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	removed, err := a.removedFromSource(ctx, tenantID, []store.DiscoveryFinding{observed})
	if err != nil {
		return store.DiscoveryFinding{}, err
	}
	if _, gone := removed[observed.ID]; gone {
		return store.DiscoveryFinding{}, orchestrator.ErrDiscoveryClaimChanged
	}
	return a.orch.ClaimReviewedDiscoveryFinding(ctx, tenantID, id, req.ExpectedRunID, identity, req.Reason, req.metadataPatch())
}

//trstctl:mutation
func (a *API) dismissDiscoveryFinding(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req discoveryFindingTriageRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.ExpectedRunID != "" {
			return 0, nil, errStatus(http.StatusBadRequest, "expected_run_id applies only to reviewed claims")
		}
		if _, uerr := googleuuid.Parse(r.PathValue("id")); uerr != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "id must be a valid UUID")
		}
		f, err := a.orch.DismissDiscoveryFinding(ctx, tenantID, r.PathValue("id"), req.Reason, req.metadataPatch())
		if err != nil {
			return 0, nil, discoveryTriageError(err)
		}
		return http.StatusOK, toDiscoveryFindingResponse(f), nil
	})
}

func discoveryTriageError(err error) error {
	if errors.Is(err, orchestrator.ErrDiscoveryManagedIdentityIDInvalid) {
		return errStatus(http.StatusBadRequest, "managed_identity_id must be a UUID")
	}
	if errors.Is(err, discovery.ErrInvalidTriageTransition) || errors.Is(err, orchestrator.ErrDiscoveryClaimChanged) || errors.Is(err, store.ErrResourceAdmissionBusy) {
		return errStatusFrom(http.StatusConflict, err)
	}
	if store.IsNotFound(err) {
		return errStatus(http.StatusNotFound, "discovery finding not found")
	}
	return err
}

// reservedFindingKinds are the finding kinds the native cloud collectors
// record; the graph draws GRANTS_ACCESS and KEY_OF edges from them, so a manual
// source config must not be able to assert them (N0038).
var reservedFindingKinds = map[string]bool{"cloud_access_key": true, "secret_store_api_key": true}

// ReservedManualFindingKind reports whether kind is one only a native
// collector records. The server-side recorder uses it so a source row stored
// before the API refused these kinds cannot still assert them (N0038).
func ReservedManualFindingKind(kind string) bool {
	return reservedFindingKinds[strings.ToLower(strings.TrimSpace(kind))]
}

// refuseReservedManualFindingKinds rejects a source config whose findings list
// names a collector-owned finding kind.
func refuseReservedManualFindingKinds(obj map[string]json.RawMessage) error {
	raw, ok := obj["findings"]
	if !ok {
		return nil
	}
	var findings []struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &findings); err != nil {
		return nil // the shape is validated where the findings are read
	}
	for _, f := range findings {
		if reservedFindingKinds[strings.ToLower(strings.TrimSpace(f.Kind))] {
			return errStatus(http.StatusBadRequest, "findings of kind "+strings.TrimSpace(f.Kind)+" are recorded only by the native collector; a manual source cannot assert them")
		}
	}
	return nil
}

func validateDiscoverySourceRequest(req discoverySourceRequest) (json.RawMessage, error) {
	req.Kind = strings.TrimSpace(req.Kind)
	req.Name = strings.TrimSpace(req.Name)
	if req.Kind == "" {
		return nil, errStatus(http.StatusBadRequest, "kind is required")
	}
	if req.Name == "" {
		return nil, errStatus(http.StatusBadRequest, "name is required")
	}
	if _, ok := sourcecatalog.Find(req.Kind); !ok {
		return nil, errStatus(http.StatusBadRequest, "kind must be one of "+strings.Join(sourcecatalog.Kinds(), ", "))
	}
	cfg := req.Config
	if len(cfg) == 0 {
		cfg = json.RawMessage(`{}`)
	}
	if len(cfg) > 64*1024 {
		return nil, errStatus(http.StatusRequestEntityTooLarge, "discovery source config exceeds 64 KiB")
	}
	if err := inputtext.OneSpelling(cfg); err != nil {
		return nil, errStatusFrom(http.StatusBadRequest, err)
	}
	if err := sourcecatalog.ValidateControlFieldCase(cfg); err != nil {
		return nil, errStatusFrom(http.StatusBadRequest, err)
	}
	if req.Kind == cloudsecret.SourceKind || req.Kind == "secret_store" {
		// Check and store the same exact-case typed shape the worker executes.
		// A raw Token_Ref or Allow_Private_Endpoint otherwise skips the API's
		// case-sensitive grants but binds to the worker's Go struct fields.
		_, canonical, err := cloudsecret.DecodeSourceConfig(cfg)
		if err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
		cfg = canonical
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(cfg, &obj); err != nil || obj == nil {
		return nil, errStatus(http.StatusBadRequest, "config must be a JSON object")
	}
	if err := refuseReservedManualFindingKinds(obj); err != nil {
		return nil, err
	}
	if req.Kind == k8stls.SourceKind {
		for key := range obj {
			if strings.EqualFold(key, "preparation_authorized") {
				return nil, errStatus(http.StatusBadRequest, "preparation_authorized is recorded by the server after permission checks")
			}
		}
	}
	if err := validateDiscoveryReferenceFieldsIn(cfg, "config"); err != nil {
		return nil, err
	}
	secretGuardObject := obj
	if req.Kind == assessment.SourceKind {
		// Typed admission rejects unknown credential fields at every fixed schema
		// level. IAM policy/context dictionaries contain public names such as
		// aws:TokenIssueTime; the generic secret-name heuristic cannot classify them.
		if _, err := assessment.DecodeSource(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
		secretGuardObject = make(map[string]json.RawMessage, len(obj))
		for key, value := range obj {
			if key != "assessment" {
				secretGuardObject[key] = value
			}
		}
	}
	if containsInlineSecret(secretGuardObject) {
		return nil, errStatus(http.StatusBadRequest, "config may contain credential references, not inline secret values")
	}
	if err := sourcecatalog.ValidateConfig(req.Kind, cfg); err != nil {
		return nil, errStatusFrom(http.StatusBadRequest, err)
	}
	if req.Kind == cloudsecret.SourceKind || req.Kind == "secret_store" {
		if err := cloudsecret.ValidateProviderOptions(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == "network" || req.Kind == "ssh" {
		if _, err := segmentscan.Resolve(req.Kind, cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == sshcollection.SourceKind {
		if _, err := sshcollection.DecodeConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == adcsdiscovery.SourceKind {
		if _, err := adcsdiscovery.ResolveInventoryIntent(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == assessment.SourceKind {
		if _, err := assessment.DecodeSource(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}

	if req.Kind == azureiam.SourceKind {
		if _, err := azureiam.DecodeConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == gcpiam.SourceKind {
		if _, err := gcpiam.DecodeConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == nhi.SourceKind {
		if err := nhi.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == apikey.SourceKind {
		if err := apikey.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == oauthgrant.SourceKind {
		if err := oauthgrant.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == serviceaccount.SourceKind {
		if err := serviceaccount.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == nhibehavior.SourceKind {
		if err := nhibehavior.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == compromise.SourceKind {
		if err := compromise.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == pamsignin.SourceKind {
		if _, err := pamsignin.ParseConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	if req.Kind == k8stls.SourceKind {
		if err := k8stls.ValidateConfig(cfg); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
	}
	return append(json.RawMessage(nil), cfg...), nil
}

func validateDiscoverySegmentRequest(req discoverySegmentRequest) (store.DiscoverySegment, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 256 {
		return store.DiscoverySegment{}, errStatus(http.StatusBadRequest, "segment name is required and must be at most 256 bytes")
	}
	if len(req.Ranges) == 0 || len(req.Ranges) > 256 {
		return store.DiscoverySegment{}, errStatus(http.StatusBadRequest, "segment ranges must contain between 1 and 256 declarations")
	}
	ranges := make([]string, 0, len(req.Ranges))
	for _, value := range req.Ranges {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 4096 {
			return store.DiscoverySegment{}, errStatus(http.StatusBadRequest, "segment ranges must be non-empty and at most 4096 bytes each")
		}
		ranges = append(ranges, value)
	}
	if err := segmentscan.ValidateDeclarations(ranges); err != nil {
		return store.DiscoverySegment{}, errStatusFrom(http.StatusBadRequest, err)
	}
	staleness := req.StalenessHours
	if staleness == 0 {
		staleness = 168
	}
	if staleness < 1 || staleness > 8760 {
		return store.DiscoverySegment{}, errStatus(http.StatusBadRequest, "staleness_hours must be between 1 and 8760")
	}
	reason := strings.TrimSpace(req.ExclusionReason)
	if req.Excluded && reason == "" {
		return store.DiscoverySegment{}, errStatus(http.StatusBadRequest, "excluded segments require an exclusion_reason")
	}
	return store.DiscoverySegment{
		Name: name, Ranges: ranges, StalenessHours: staleness,
		Excluded: req.Excluded, ExclusionReason: reason,
	}, nil
}

func (a *API) discoveryPrivateEgressRequested(cfg json.RawMessage) (bool, error) {
	var decoded any
	if err := json.Unmarshal(cfg, &decoded); err != nil {
		return false, errStatus(http.StatusBadRequest, "config must be a JSON object")
	}
	return discoveryPrivateEgressRequestedValue(decoded, a.validateTenantPrivateEgressCIDRs)
}

// requireDiscoveryCredentialRefsBound checks every env:NAME credential reference a
// discovery configuration of this kind names against the operator's bindings
// (CR-008): bound to this tenant and this source kind, and to the origin of every
// endpoint the configuration names beside it. The three cloud machine identity
// kinds name their endpoints by role and default them, so each of their references
// is checked against exactly the endpoints it is sent to, defaults included. For
// every kind the worker checks again before it reads a value, and pins its HTTP
// clients to the bound origins, which also holds a provider's default endpoints.
func (a *API) requireDiscoveryCredentialRefsBound(tenantID, kind string, cfg json.RawMessage) error {
	switch kind {
	case azureiam.SourceKind:
		source, err := azureiam.DecodeConfig(cfg)
		if err != nil {
			return errStatusFrom(http.StatusBadRequest, err)
		}
		source = azureiam.Defaults(source)
		if err := a.requireOutboundEnvCredentialRefBound(tenantID, kind, source.GraphTokenFileRef, "config.graph_token_file_ref", source.GraphEndpoint); err != nil {
			return err
		}
		return a.requireOutboundEnvCredentialRefBound(tenantID, kind, source.ARMTokenFileRef, "config.arm_token_file_ref", source.ARMEndpoint)
	case gcpiam.SourceKind:
		source, err := gcpiam.DecodeConfig(cfg)
		if err != nil {
			return errStatusFrom(http.StatusBadRequest, err)
		}
		return a.requireOutboundEnvCredentialRefBound(tenantID, kind, source.TokenFileRef, "config.token_file_ref", gcpiam.Endpoints(source)...)
	case assessment.SourceKind:
		source, err := assessment.DecodeSource(cfg)
		if err != nil {
			return errStatusFrom(http.StatusBadRequest, err)
		}
		return a.requireOutboundEnvCredentialRefBound(tenantID, kind, source.SessionFileRef, "config.session_file_ref", awsIAMSourceEndpoint(source))
	}
	var decoded any
	if err := json.Unmarshal(cfg, &decoded); err != nil {
		return errStatus(http.StatusBadRequest, "config must be a JSON object")
	}
	return a.requireDiscoveryCredentialRefsBoundValue(tenantID, kind, "config", decoded)
}

// environmentRefsOnly names the cloud kinds whose runs resolve env: references and nothing
// else. A secret:// reference is refused when it is entered, not on every run.
func environmentRefsOnly(kind string) bool {
	switch kind {
	case "cloud_certificate", "cloud_secret", "cloud_access_key", "cloud_kms_key", "load_balancer_tls", "cloud_network_path":
		return true
	}
	return false
}

// awsIAMSourceEndpoint is the IAM endpoint a cloud_machine_entitlement source and
// its reviewed changes are sent to: the configured one or the AWS default.
func awsIAMSourceEndpoint(source assessment.SourceConfig) string {
	if endpoint := strings.TrimSpace(source.Endpoint); endpoint != "" {
		return endpoint
	}
	return "https://iam.amazonaws.com"
}

func (a *API) requireDiscoveryCredentialRefsBoundValue(tenantID, kind, path string, v any) error {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		var destinations []string
		for key, child := range x {
			keys = append(keys, key)
			if endpoint, ok := child.(string); ok && strings.TrimSpace(endpoint) != "" && sourcecatalog.DiscoveryEndpointKey(key) {
				destinations = append(destinations, endpoint)
			}
		}
		sort.Strings(keys)
		sort.Strings(destinations)
		for _, key := range keys {
			child := x[key]
			childPath := path + "." + key
			if strings.HasSuffix(key, "_ref") {
				if ref, ok := child.(string); ok {
					if environmentRefsOnly(kind) && strings.HasPrefix(strings.TrimSpace(ref), "secret://") {
						return errStatus(http.StatusBadRequest, childPath+": this source reads its credential from the server's environment, not from the secret store. Use env:NAME and bind the name to this workspace.")
					}
					if err := a.requireOutboundEnvCredentialRefBound(tenantID, kind, ref, childPath, destinations...); err != nil {
						return err
					}
				}
			}
			if err := a.requireDiscoveryCredentialRefsBoundValue(tenantID, kind, childPath, child); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range x {
			if err := a.requireDiscoveryCredentialRefsBoundValue(tenantID, kind, fmt.Sprintf("%s[%d]", path, i), child); err != nil {
				return err
			}
		}
	}
	return nil
}

func discoveryPrivateEgressRequestedValue(v any, validate func([]string) error) (bool, error) {
	switch x := v.(type) {
	case map[string]any:
		requested := false
		if raw, ok := x["allow_private_endpoint"]; ok {
			b, ok := raw.(bool)
			if !ok {
				return false, errStatus(http.StatusBadRequest, "allow_private_endpoint must be boolean")
			}
			if b {
				if err := validatePrivateEgressCIDRGrantValue(x["private_egress_cidrs"], validate); err != nil {
					return false, err
				}
				requested = true
			}
		}
		for _, child := range x {
			childRequested, err := discoveryPrivateEgressRequestedValue(child, validate)
			if err != nil {
				return false, err
			}
			requested = requested || childRequested
		}
		return requested, nil
	case []any:
		requested := false
		for _, child := range x {
			childRequested, err := discoveryPrivateEgressRequestedValue(child, validate)
			if err != nil {
				return false, err
			}
			requested = requested || childRequested
		}
		return requested, nil
	default:
		return false, nil
	}
}

func validatePrivateEgressCIDRGrantValue(raw any, validate func([]string) error) error {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return errStatus(http.StatusBadRequest, "private_egress_cidrs is required when allow_private_endpoint is true")
	}
	cidrs := make([]string, 0, len(items))
	for _, item := range items {
		cidr, ok := item.(string)
		if !ok || strings.TrimSpace(cidr) == "" {
			return errStatus(http.StatusBadRequest, "private_egress_cidrs values must be non-empty strings")
		}
		cidrs = append(cidrs, cidr)
	}
	return validate(cidrs)
}

func validatePrivateEgressCIDRs(cidrs []string) error {
	if len(cidrs) == 0 {
		return errStatus(http.StatusBadRequest, "private_egress_cidrs is required when allow_private_endpoint is true")
	}
	for _, cidr := range cidrs {
		prefix, err := netsec.ParseEgressAllowPrefix(cidr)
		if err != nil {
			return errStatus(http.StatusBadRequest, "private_egress_cidrs contains invalid CIDR")
		}
		// Parsing is not validation here. 0.0.0.0/0 parses, and it turns this
		// allowlist into "reach anything", so the caller has to be told rather
		// than have the entry quietly ignored at dial time.
		if err := netsec.ValidateEgressAllowPrefix(prefix); err != nil {
			return errStatus(http.StatusBadRequest, "private_egress_cidrs entry is unusable: "+
				strings.TrimPrefix(err.Error(), "netsec: "))
		}
		if _, err := netsec.ParsePrivateEgressPrefix(cidr); err != nil {
			return errStatus(http.StatusBadRequest, "private_egress_cidrs must stay within a private network")
		}
	}
	return nil
}

// WithTenantPrivateEgressCeiling caps tenant-selected destinations at the
// deployment operator's approved private networks. Empty denies all grants.
func WithTenantPrivateEgressCeiling(cidrs []string) Option {
	return func(c *config) { c.tenantPrivateEgressCeiling = append([]string(nil), cidrs...) }
}

// WithTenantPrivateEgressLoopbackForTests enables local served network fixtures.
func WithTenantPrivateEgressLoopbackForTests() Option {
	return func(c *config) { c.allowTestLoopbackTenantEgress = true }
}

func (a *API) validateTenantPrivateEgressCIDRs(cidrs []string) error {
	if err := validatePrivateEgressCIDRs(cidrs); err != nil {
		return err
	}
	prefixes, err := netsec.PrivateEgressWithinCeiling(cidrs, a.tenantPrivateEgressCeiling)
	if err != nil {
		return errStatus(http.StatusBadRequest, "private_egress_cidrs exceeds the operator ceiling")
	}
	if !a.allowTestLoopbackTenantEgress {
		for _, prefix := range prefixes {
			if prefix.Addr().IsLoopback() {
				return errStatus(http.StatusBadRequest, "private_egress_cidrs must exclude loopback networks")
			}
		}
	}
	return nil
}

func containsInlineSecret(v any) bool {
	switch x := v.(type) {
	case map[string]json.RawMessage:
		for key, raw := range x {
			if inlineSecretKey(key) {
				return true
			}
			var nested any
			if err := json.Unmarshal(raw, &nested); err == nil && containsInlineSecret(nested) {
				return true
			}
		}
	case map[string]any:
		for key, val := range x {
			if inlineSecretKey(key) || containsInlineSecret(val) {
				return true
			}
		}
	case []any:
		for _, val := range x {
			if containsInlineSecret(val) {
				return true
			}
		}
	}
	return false
}

func inlineSecretKey(key string) bool {
	k := strings.ToLower(strings.ReplaceAll(key, "-", "_"))
	if strings.HasSuffix(k, "_key") && k != "tag_key" && k != "label_key" && k != "public_key" && k != "project_key" {
		return true
	}
	if strings.Contains(k, "ref") || strings.Contains(k, "name") || strings.Contains(k, "id") {
		return false
	}
	if strings.Contains(k, "secret") || strings.Contains(k, "password") || strings.Contains(k, "passphrase") || strings.Contains(k, "token") {
		return true
	}
	switch k {
	case "password", "passphrase", "secret", "token", "private_key", "privatekey", "credential", "value":
		return true
	default:
		return strings.HasSuffix(k, "_secret") || strings.HasSuffix(k, "_token")
	}
}

func toDiscoverySourceResponse(src store.DiscoverySource) discoverySourceResponse {
	cfg := publicDiscoverySourceConfig(src.Kind, src.Config)
	return discoverySourceResponse{
		ID: src.ID, TenantID: src.TenantID, Kind: src.Kind, Name: src.Name,
		Config: cfg, PreparationAuthorized: src.PreparationAuthorized,
		CreatedAt: src.CreatedAt, UpdatedAt: src.UpdatedAt,
	}
}

// Source configs are operational declarations, not a credential read API.
// Older declarations may predate admission checks, so scrub them on every read
// as well as rejecting new literal-bearing declarations before the event log.
func publicDiscoverySourceConfig(kind string, raw json.RawMessage) json.RawMessage {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return json.RawMessage(`{}`)
	}
	if capability, ok := sourcecatalog.Find(kind); ok && len(capability.Providers) > 0 {
		allowed := make(map[string]bool)
		allowedTop := make(map[string]bool)
		for _, field := range capability.Configuration {
			top, _, _ := strings.Cut(field.Path, ".")
			allowedTop[strings.TrimSuffix(top, "[]")] = true
			if key, ok := strings.CutPrefix(field.Path, "providers[]."); ok && !strings.Contains(key, ".") {
				allowed[key] = true
			}
		}
		for key := range obj {
			if !allowedTop[key] {
				delete(obj, key)
			}
		}
		if providers, ok := obj["providers"].([]any); ok {
			for _, provider := range providers {
				if fields, ok := provider.(map[string]any); ok {
					for key := range fields {
						if !allowed[key] {
							delete(fields, key)
						}
					}
				}
			}
		}
	}
	redactDiscoveryConfigValue(obj, false)
	out, err := json.Marshal(obj)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return out
}

// hiddenConfigKey names a configuration field that no read returns.
func hiddenConfigKey(key string) bool {
	refField := strings.HasSuffix(strings.ToLower(strings.ReplaceAll(key, "-", "_")), "_ref")
	return refField || inlineSecretKey(key) || credentialReferenceField(key)
}

func redactDiscoveryConfigValue(value any, evidence bool) {
	switch x := value.(type) {
	case map[string]any:
		for key, child := range x {
			if hiddenConfigKey(key) && (inlineSecretKey(key) || !evidence || key != "credential_ref") {
				delete(x, key)
				continue
			}
			redactDiscoveryConfigValue(child, evidence || key == "observations" || key == "signals" || key == "findings")
		}
	case []any:
		for _, child := range x {
			redactDiscoveryConfigValue(child, evidence)
		}
	}
}

func toDiscoverySegmentResponse(segment store.DiscoverySegment) discoverySegmentResponse {
	return discoverySegmentResponse{
		ID: segment.ID, Name: segment.Name, Ranges: segment.Ranges,
		StalenessHours: segment.StalenessHours, Excluded: segment.Excluded,
		ExclusionReason: segment.ExclusionReason, LastSweptAt: segment.LastSweptAt,
		LastSweptBy: segment.LastSweptBy, LastFoundCount: segment.LastFoundCount,
		CreatedAt: segment.CreatedAt,
	}
}

func toDiscoveryScheduleResponse(s store.DiscoverySchedule) discoveryScheduleResponse {
	return discoveryScheduleResponse{
		ID: s.ID, TenantID: s.TenantID, SourceID: s.SourceID, Name: s.Name,
		IntervalSeconds: s.IntervalSeconds, Enabled: s.Enabled,
		RetiredAt: s.RetiredAt,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

// discoveryRunWithWaiting is the run's response with what a queued run waits for.
func (a *API) discoveryRunWithWaiting(ctx context.Context, tenantID string, run store.DiscoveryRun) discoveryRunResponse {
	response := toDiscoveryRunResponse(run)
	response.WaitingFor = a.relayWaiting(ctx, tenantID)(run)
	return response
}

const (
	relayOnlineWindow = 5 * time.Minute
	// relayClaimGrace is how long a queued run is no cause for concern: an agent that takes
	// scan work asks for it more than once in that time.
	relayClaimGrace = 90 * time.Second
)

// relayWaiting returns, for a queued run that an agent in a network segment executes, the
// sentence that says which agent it waits for, what to start it with and whether one is
// online. It counts the agents once for each role, and only when a run waits.
func (a *API) relayWaiting(ctx context.Context, tenantID string) func(store.DiscoveryRun) string {
	online := map[string]int{}
	return func(run store.DiscoveryRun) string {
		if run.Status != "queued" || run.Execution != segmentscan.ExecutionRelay {
			return ""
		}
		role := firstNonEmpty(run.RequiredAgentRole, "network")
		count, counted := online[role]
		if !counted {
			var err error
			if count, err = a.store.CountAgentsWithRole(ctx, tenantID, role, time.Now().Add(-relayOnlineWindow)); err != nil {
				return ""
			}
			online[role] = count
		}
		return relayWaitingText(role, run.Segment, count, time.Since(run.CreatedAt))
	}
}

func relayWaitingText(role, segment string, online int, waited time.Duration) string {
	agent := "an agent with the " + role + " role"
	if segment != "" {
		agent += " in the segment " + segment
	}
	switch {
	case online == 0:
		return "This run waits for " + agent + ", and none is online. Enroll one and start it with --relay-claim."
	case waited < relayClaimGrace:
		return "This run waits for " + agent + " to take it."
	case online == 1:
		return "This run waits for " + agent + ". One agent with that role is online and does not take scan work: restart it with --relay-claim."
	default:
		return fmt.Sprintf("This run waits for %s. %d agents with that role are online and none takes scan work here: restart one with --relay-claim.", agent, online)
	}
}

func toDiscoveryRunResponse(run store.DiscoveryRun) discoveryRunResponse {
	targetResults := make([]discoveryTargetResultResponse, 0, len(run.TargetResults))
	for _, result := range run.TargetResults {
		detail := result.Error
		if !run.ErrorClassified {
			detail = orchestrator.SanitizeDiscoveryRunError(detail)
		}
		targetResults = append(targetResults, discoveryTargetResultResponse{
			Kind: result.Kind, Target: result.Target, Status: result.Status, Error: detail,
		})
	}
	detail := run.Error
	if !run.ErrorClassified {
		detail = orchestrator.DiscoveryRunDiagnostic(run)
	}
	return discoveryRunResponse{
		TargetResults: targetResults,
		ID:            run.ID, TenantID: run.TenantID, SourceID: run.SourceID, ScheduleID: run.ScheduleID,
		RetryOfRunID: run.RetryOfRunID,
		Status:       run.Status, DryRun: run.DryRun, RequestedBy: run.RequestedBy,
		Execution: run.Execution, Segment: run.Segment, RequiredAgentRole: run.RequiredAgentRole,
		RequiredAgentID: run.RequiredAgentID, ExecutedByAgentID: run.ExecutedByAgentID,
		Targets: run.Targets, Discovered: run.Discovered, Failed: run.Failed, Rejected: run.Rejected,
		Blocked: run.Blocked, Error: detail, StartedAt: run.StartedAt, CompletedAt: run.CompletedAt, CreatedAt: run.CreatedAt,
	}
}

func toDiscoveryFindingResponse(f store.DiscoveryFinding) discoveryFindingResponse {
	meta := f.Metadata
	if len(meta) == 0 {
		meta = json.RawMessage(`{}`)
	}
	if f.Kind == orchestrator.AttackPathFindingKind {
		meta = attackPathFindingMetadataView(meta, f.AttackPathRefusedOrigin)
	}
	firstSeen, lastSeen, seen := f.FirstSeenAt, f.LastSeenAt, f.SeenCount
	if firstSeen.IsZero() {
		firstSeen = f.DiscoveredAt
	}
	if lastSeen.IsZero() {
		lastSeen = f.DiscoveredAt
	}
	if seen < 1 {
		seen = 1
	}
	return discoveryFindingResponse{
		ID: f.ID, TenantID: f.TenantID, RunID: f.RunID, SourceID: f.SourceID,
		Kind: f.Kind, Ref: f.Ref, Provenance: f.Provenance, Fingerprint: f.Fingerprint,
		RiskScore: f.RiskScore, Metadata: meta, DiscoveredAt: f.DiscoveredAt,
		TriageStatus: f.TriageStatus, ManagedIdentityID: f.ManagedIdentityID,
		TriageActor: f.TriageActor, TriageReason: f.TriageReason, TriagedAt: f.TriagedAt,
		FirstSeenAt: firstSeen, LastSeenAt: lastSeen, SeenCount: seen,
		TriageAssignee: f.TriageAssignee, TriageDueAt: f.TriageDueAt, TriageEvidenceRef: f.TriageEvidenceRef,
		RiskAcceptedUntil: f.RiskAcceptedUntil, Overdue: findingOverdue(f, time.Now()), Regressed: findingRegressed(f),
	}
}

func toDiscoveryMonitoringSource(row store.DiscoveryMonitoringSource) DiscoveryMonitoringSource {
	detail := row.LastRunError
	if !row.LastRunErrorClassified {
		detail = orchestrator.DiscoveryRunDiagnostic(store.DiscoveryRun{Error: detail, Targets: row.LastRunTargets, Failed: row.LastRunFailed})
	}
	item := DiscoveryMonitoringSource{
		SourceID: row.SourceID, Kind: row.Kind, Name: row.Name,
		BlockedReasons: []string{},
		Scheduled:      row.ScheduleID != "" && row.ScheduleEnabled,
		ScheduleID:     row.ScheduleID, MonitoringIntervalSeconds: row.MonitoringIntervalSeconds,
		LastRunID: row.LastRunID, LastRunStatus: row.LastRunStatus, LastRunError: detail,
		LastRunCompletedAt: row.LastRunCompletedAt, LastDiscoveryAt: row.LastDiscoveryAt,
		RunCount: row.RunCount, CompletedRunCount: row.CompletedRunCount,
		FailedRunCount: row.FailedRunCount, FindingCount: row.FindingCount,
		OpenFindingCount: row.OpenFindingCount, CertificateInventoryCount: row.CertificateInventoryCount,
		RepositoryPath: "/api/v1/certificates", FindingsPath: "/api/v1/discovery/findings",
		UpdatedAt: row.UpdatedAt,
	}
	if row.LastRunID != "" {
		item.FindingsPath = "/api/v1/discovery/findings?run_id=" + url.QueryEscape(row.LastRunID)
	}
	return item
}

func discoveryMonitoringActive(item DiscoveryMonitoringSource) bool {
	if !item.Scheduled || !item.ExecutionReady {
		return false
	}
	switch item.LastRunStatus {
	case "", "queued", "running", "succeeded", "partial":
		return true
	default:
		return false
	}
}
