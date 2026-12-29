// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/discovery"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const defaultCTMonitoringName = "Certificate Transparency monitor"

type ctMonitoringRequest struct {
	SourceID             string   `json:"source_id,omitempty"`
	Name                 string   `json:"name,omitempty"`
	Logs                 []string `json:"logs"`
	WatchedDomains       []string `json:"watched_domains"`
	MaxBatch             int      `json:"max_batch,omitempty"`
	RunNow               bool     `json:"run_now,omitempty"`
	DryRun               bool     `json:"dry_run,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
	CABundlePEM          string   `json:"ca_bundle_pem,omitempty"`
	// PollIntervalSeconds is how often the logs are read; 0 keeps the current interval.
	PollIntervalSeconds int `json:"poll_interval_seconds,omitempty"`
}

type ctMonitoringSourceConfig struct {
	Logs                 []string `json:"logs"`
	WatchedDomains       []string `json:"watched_domains"`
	MaxBatch             int      `json:"max_batch,omitempty"`
	AllowPrivateEndpoint bool     `json:"allow_private_endpoint,omitempty"`
	PrivateEgressCIDRs   []string `json:"private_egress_cidrs,omitempty"`
	CABundlePEM          string   `json:"ca_bundle_pem,omitempty"`
}

type ctMonitoringResponse struct {
	Capability              string                     `json:"capability"`
	WatchlistPath           string                     `json:"watchlist_path"`
	SourcesPath             string                     `json:"sources_path"`
	RunsPath                string                     `json:"runs_path"`
	FindingsPath            string                     `json:"findings_path"`
	NotificationDestination string                     `json:"notification_destination"`
	OutboxBackedAlerts      bool                       `json:"outbox_backed_alerts"`
	WatchedDomains          []string                   `json:"watched_domains"`
	Logs                    []ctMonitoringLogResponse  `json:"logs"`
	RetiredLogs             []ctMonitoringLogResponse  `json:"retired_logs"`
	Summary                 ctMonitoringSummary        `json:"summary"`
	Source                  *discoverySourceResponse   `json:"source,omitempty"`
	Run                     *discoveryRunResponse      `json:"run,omitempty"`
	Findings                []discoveryFindingResponse `json:"findings"`
	NextCursor              string                     `json:"next_cursor,omitempty"`
	// PollIntervalSeconds is how often the source shown in Source is read, and 0 when
	// nothing reads it by itself.
	PollIntervalSeconds int  `json:"poll_interval_seconds"`
	PollPaused          bool `json:"poll_paused,omitempty"`
}

type ctMonitoringLogResponse struct {
	URL          string     `json:"url"`
	NextIndex    int64      `json:"next_index"`
	Status       string     `json:"status"`
	LastError    string     `json:"last_error,omitempty"`
	LastPolledAt *time.Time `json:"last_polled_at,omitempty"`
	RetiredAt    *time.Time `json:"retired_at,omitempty"`
}

type ctMonitoringSummary struct {
	SourceCount             int `json:"source_count"`
	WatchedDomainCount      int `json:"watched_domain_count"`
	LogCount                int `json:"log_count"`
	RetiredLogCount         int `json:"retired_log_count"`
	FailedLogCount          int `json:"failed_log_count"`
	FindingCount            int `json:"finding_count"`
	UnexpectedIssuanceCount int `json:"unexpected_issuance_count"`
	OpenFindingCount        int `json:"open_finding_count"`
	InvestigatingCount      int `json:"investigating_count"`
	ManagedCount            int `json:"managed_count"`
	DismissedCount          int `json:"dismissed_count"`
	RemediatedCount         int `json:"remediated_count"`
	AcceptedRiskCount       int `json:"accepted_risk_count"`
	OverdueCount            int `json:"overdue_count"`
	RegressedCount          int `json:"regressed_count"`
	OutboxAlertChannelCount int `json:"outbox_alert_channel_count"`
	// TriageCounts counts every CT finding by triage status (never-triaged
	// as unmanaged), for the dashboard's status filter.
	TriageCounts map[string]int `json:"triage_counts"`
}

func (a *API) getCTMonitoring(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	page, err := discoveryDashboardPageFromQuery(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	out, err := a.ctMonitoringStatus(r.Context(), tenantID, nil, nil, page)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) updateCTMonitoring(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ctMonitoringRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		cfg, err := ctMonitoringConfigFromRequest(req, a.ctLogLoopbackHTTPForTests)
		if err != nil {
			return 0, nil, err
		}
		if err := checkCTPollInterval(req.PollIntervalSeconds); err != nil {
			return 0, nil, err
		}
		cfgJSON, err := json.Marshal(cfg)
		if err != nil {
			return 0, nil, err
		}
		if err := a.requireDiscoveryCredentialRefsBound(tenantID, "ct_log", cfgJSON); err != nil {
			return 0, nil, err
		}
		privateEgress, err := a.discoveryPrivateEgressRequested(cfgJSON)
		if err != nil {
			return 0, nil, err
		}
		if privateEgress {
			if err := a.requirePrivateEgressPermission(ctx, tenantID); err != nil {
				return 0, nil, err
			}
		}

		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = defaultCTMonitoringName
		}
		if reason, reserved := reservedProductDiscoveryDeclaration("ct_log", name); reserved {
			return 0, nil, errStatus(http.StatusBadRequest, reason)
		}
		sourceID, err := a.ctMonitoringSourceID(ctx, tenantID, strings.TrimSpace(req.SourceID), name)
		if err != nil {
			return 0, nil, err
		}
		start := time.Now()
		source, err := a.orch.UpsertDiscoverySource(ctx, tenantID, store.DiscoverySource{
			ID: sourceID, Kind: "ct_log", Name: name, Config: cfgJSON,
		})
		a.observeFeature("discovery", "ct_monitoring_update", start, err)
		if err != nil {
			return 0, nil, err
		}

		if err := a.ensureCTPolling(ctx, tenantID, source, req.PollIntervalSeconds); err != nil {
			return 0, nil, err
		}

		var run *store.DiscoveryRun
		if req.RunNow {
			start = time.Now()
			queued, err := a.orch.QueueDiscoveryRun(ctx, tenantID, store.DiscoveryRun{
				SourceID: source.ID, DryRun: req.DryRun,
			})
			a.observeFeature("discovery", "ct_monitoring_run", start, err)
			if err != nil {
				return 0, nil, err
			}
			run = &queued
		}
		out, err := a.ctMonitoringStatus(ctx, tenantID, &source, run, firstDiscoveryDashboardPage)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, out, nil
	})
}

// N0167: public CT logs cap a get-entries batch near 1000, and a source watches
// a handful of logs; larger values only multiply memory per discovery run.
const (
	ctMonitoringMaxBatch = 1000
	ctMonitoringMaxLogs  = 16
)

func ctMonitoringConfigFromRequest(req ctMonitoringRequest, allowLoopbackHTTP ...bool) (ctMonitoringSourceConfig, error) {
	logs, err := cleanCTLogURLs(req.Logs, allowLoopbackHTTP...)
	if err != nil {
		return ctMonitoringSourceConfig{}, err
	}
	if len(logs) == 0 {
		return ctMonitoringSourceConfig{}, errStatus(http.StatusBadRequest, "logs must include at least one CT log URL")
	}
	if len(logs) > ctMonitoringMaxLogs {
		return ctMonitoringSourceConfig{}, errStatus(http.StatusBadRequest, "logs must not list more than "+strconv.Itoa(ctMonitoringMaxLogs)+" CT logs")
	}
	domains, err := cleanCTWatchedDomains(req.WatchedDomains)
	if err != nil {
		return ctMonitoringSourceConfig{}, err
	}
	if len(domains) == 0 {
		return ctMonitoringSourceConfig{}, errStatus(http.StatusBadRequest, "watched_domains must include at least one domain")
	}
	if req.MaxBatch < 0 {
		return ctMonitoringSourceConfig{}, errStatus(http.StatusBadRequest, "max_batch must be non-negative")
	}
	if req.MaxBatch > ctMonitoringMaxBatch {
		return ctMonitoringSourceConfig{}, errStatus(http.StatusBadRequest, "max_batch must not exceed "+strconv.Itoa(ctMonitoringMaxBatch))
	}
	cfg := ctMonitoringSourceConfig{
		Logs:                 logs,
		WatchedDomains:       domains,
		MaxBatch:             req.MaxBatch,
		AllowPrivateEndpoint: req.AllowPrivateEndpoint,
		PrivateEgressCIDRs:   cleanStringSet(req.PrivateEgressCIDRs),
		CABundlePEM:          strings.TrimSpace(req.CABundlePEM),
	}
	if err := ctmonitor.ValidateLogCABundle(cfg.CABundlePEM); err != nil {
		return ctMonitoringSourceConfig{}, errStatusFrom(http.StatusBadRequest, err)
	}
	return cfg, nil
}

func cleanCTLogURLs(in []string, allowLoopbackHTTP ...bool) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return nil, errStatus(http.StatusBadRequest, "logs must contain absolute http(s) URLs")
		}
		if u.Scheme != "https" && u.Scheme != "http" {
			return nil, errStatus(http.StatusBadRequest, "logs must use http or https")
		}
		if u.User != nil {
			return nil, errStatus(http.StatusBadRequest, "logs must not contain credentials")
		}
		if err := ctmonitor.ValidateLogBaseURL(raw, allowLoopbackHTTP...); err != nil {
			return nil, errStatusFrom(http.StatusBadRequest, err)
		}
		u.Fragment = ""
		normalized := u.String()
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	sort.Strings(out)
	return out, nil
}

func validateCTLogSourceURLs(raw json.RawMessage, allowLoopbackHTTP ...bool) error {
	var cfg struct {
		Log  string   `json:"log"`
		Logs []string `json:"logs"`

		CABundlePEM string `json:"ca_bundle_pem"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return errStatus(http.StatusBadRequest, "CT monitoring config must be valid JSON")
	}
	urls := append(append([]string(nil), cfg.Logs...), cfg.Log)
	if err := ctmonitor.ValidateLogCABundle(strings.TrimSpace(cfg.CABundlePEM)); err != nil {
		return errStatusFrom(http.StatusBadRequest, err)
	}
	_, err := cleanCTLogURLs(urls, allowLoopbackHTTP...)
	return err
}

// WithCTLogLoopbackHTTPForTests allows loopback CT fixtures in served tests.
func WithCTLogLoopbackHTTPForTests() Option {
	return func(c *config) { c.ctLogLoopbackHTTPForTests = true }
}

// ctWatchedTarget names a watched entry in a plan preview: "ip:" for an IP
// address, "range:" for a CIDR range (N10-L2), otherwise "domain:".
func ctWatchedTarget(watched string) string {
	if prefix, ok := ctmonitor.WatchedIPPrefix(watched); ok {
		if prefix.IsSingleIP() {
			return "ip:" + watched
		}
		return "range:" + watched
	}
	return "domain:" + watched
}

func cleanCTWatchedDomains(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, raw := range in {
		domain := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if domain == "" {
			continue
		}
		// An IP address or CIDR range watches certificates' IP address
		// names (N10-L2); one matching every address is refused.
		if prefix, ok := ctmonitor.WatchedIPPrefix(domain); ok {
			if prefix.Bits() == 0 {
				return nil, errStatus(http.StatusBadRequest, "watched_domains may not hold a range that matches every address")
			}
			domain = prefix.String()
			if prefix.IsSingleIP() {
				domain = prefix.Addr().String()
			}
			if _, dup := seen[domain]; !dup {
				seen[domain] = struct{}{}
				out = append(out, domain)
			}
			continue
		}
		if strings.ContainsAny(domain, "/:@ \t\r\n") || strings.HasPrefix(domain, "*.") {
			return nil, errStatus(http.StatusBadRequest, "watched_domains must contain DNS domain names, IP addresses or CIDR ranges, not URLs or wildcards")
		}
		if !strings.Contains(domain, ".") {
			return nil, errStatus(http.StatusBadRequest, "watched_domains must include a registrable domain")
		}
		if _, ok := seen[domain]; ok {
			continue
		}
		seen[domain] = struct{}{}
		out = append(out, domain)
	}
	sort.Strings(out)
	return out, nil
}

func cleanStringSet(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]struct{}{}
	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if _, ok := seen[raw]; ok {
			continue
		}
		seen[raw] = struct{}{}
		out = append(out, raw)
	}
	sort.Strings(out)
	return out
}

func (a *API) ctMonitoringSourceID(ctx context.Context, tenantID, requestedID, name string) (string, error) {
	// The tenant-local source name is an identity, not merely a display label.
	// Reject a cross-kind collision before appending an immutable declaration;
	// otherwise an existing source could be converted to CT monitoring, or a
	// conflicting rename would leave an unprojectable event in the log.
	byName, nameErr := a.store.GetDiscoverySourceByName(ctx, tenantID, name)
	if nameErr != nil && !store.IsNotFound(nameErr) {
		return "", nameErr
	}
	nameExists := nameErr == nil
	if nameExists && byName.Kind != "ct_log" {
		return "", errStatus(http.StatusConflict, "source name belongs to a different discovery source kind")
	}
	if requestedID != "" {
		if _, err := googleuuid.Parse(requestedID); err != nil {
			return "", errStatus(http.StatusBadRequest, "source_id must be a UUID")
		}
		src, err := a.store.GetDiscoverySource(ctx, tenantID, requestedID)
		if err != nil {
			return "", err
		}
		if src.Kind != "ct_log" {
			return "", errStatus(http.StatusConflict, "source_id is not a ct_log discovery source")
		}
		if nameExists && byName.ID != requestedID {
			return "", errStatus(http.StatusConflict, "source name belongs to a different CT discovery source")
		}
		return requestedID, nil
	}
	if nameExists {
		return byName.ID, nil
	}
	return "", nil
}

func (a *API) ctMonitoringStatus(ctx context.Context, tenantID string, primary *store.DiscoverySource, queued *store.DiscoveryRun, page discoveryDashboardPage) (ctMonitoringResponse, error) {
	out := ctMonitoringResponse{
		Capability:              "F17",
		WatchlistPath:           "/api/v1/discovery/ct-monitoring",
		SourcesPath:             "/api/v1/discovery/sources",
		RunsPath:                "/api/v1/discovery/runs",
		FindingsPath:            "/api/v1/discovery/findings",
		NotificationDestination: "notification.unexpected_issuance",
		OutboxBackedAlerts:      true,
		Summary: ctMonitoringSummary{
			OutboxAlertChannelCount: len(a.notificationChannels),
			TriageCounts:            map[string]int{},
		},
		Findings: []discoveryFindingResponse{},
		// The document types the three lists as non-nullable arrays; a
		// watchlist with no entries answers [], never null.
		WatchedDomains: []string{},
		Logs:           []ctMonitoringLogResponse{},
		RetiredLogs:    []ctMonitoringLogResponse{},
	}

	sources, err := a.store.ListDiscoverySourcesOfKind(ctx, tenantID, "ct_log")
	if err != nil {
		return out, err
	}
	sourceByID := map[string]store.DiscoverySource{}
	for _, src := range sources {
		sourceByID[src.ID] = src
		out.Summary.SourceCount++
		if out.Source == nil {
			resp := toDiscoverySourceResponse(src)
			out.Source = &resp
		}
		addCTConfigToStatus(&out, src.Config)
	}
	if primary != nil {
		resp := toDiscoverySourceResponse(*primary)
		out.Source = &resp
		if _, ok := sourceByID[primary.ID]; !ok {
			out.Summary.SourceCount++
		}
		sourceByID[primary.ID] = *primary
		addCTConfigToStatus(&out, primary.Config)
	}
	if out.Source != nil {
		source, known := sourceByID[out.Source.ID]
		if known {
			schedule, err := a.store.GetDiscoveryScheduleByName(ctx, tenantID, ctPollScheduleName(source))
			switch {
			case err == nil && schedule.RetiredAt == nil:
				out.PollIntervalSeconds, out.PollPaused = schedule.IntervalSeconds, !schedule.Enabled
			case err != nil && !store.IsNotFound(err):
				return out, err
			}
		}
	}
	if queued != nil {
		resp := toDiscoveryRunResponse(*queued)
		out.Run = &resp
	} else {
		var latest *store.DiscoveryRun
		for sourceID := range sourceByID {
			run, err := a.store.GetLatestDiscoveryRunForSource(ctx, tenantID, sourceID)
			if err != nil {
				if store.IsNotFound(err) {
					continue
				}
				return out, err
			}
			if latest == nil || run.CreatedAt.After(latest.CreatedAt) || (run.CreatedAt.Equal(latest.CreatedAt) && run.ID > latest.ID) {
				copy := run
				latest = &copy
			}
		}
		if latest != nil {
			resp := toDiscoveryRunResponse(*latest)
			out.Run = &resp
		}
	}

	if domains, err := a.store.ListWatchedDomains(ctx, tenantID); err == nil {
		for _, domain := range domains {
			addString(&out.WatchedDomains, domain)
		}
	} else {
		return out, err
	}
	if checkpoints, err := a.store.ListCTLogCheckpointHistory(ctx, tenantID); err == nil {
		for _, checkpoint := range checkpoints {
			if checkpoint.Active {
				addCTCheckpoint(&out.Logs, checkpoint)
				if checkpoint.LastPollStatus == store.CTPollFailed {
					out.Summary.FailedLogCount++
				}
			} else {
				addCTCheckpoint(&out.RetiredLogs, checkpoint)
			}
		}
	} else {
		return out, err
	}

	// Counts cover every finding recorded under a CT-log source; the list is
	// one page of them, optionally narrowed by triage status.
	ctFindings := store.DiscoveryFindingFilter{SourceKind: "ct_log"}
	tallies, err := a.store.TallyDiscoveryFindings(ctx, tenantID, ctFindings, time.Now())
	if err != nil {
		return out, err
	}
	for _, tally := range tallies {
		out.Summary.FindingCount += tally.Count
		out.Summary.TriageCounts[tally.TriageStatus] += tally.Count
		out.Summary.OverdueCount += tally.Overdue
		out.Summary.RegressedCount += tally.Regressed
		if tally.Kind == "ct_unexpected_issuance" {
			out.Summary.UnexpectedIssuanceCount += tally.Count
		}
		switch discovery.TriageStatus(tally.TriageStatus) {
		case discovery.TriageUnmanaged:
			out.Summary.OpenFindingCount += tally.Count
		case discovery.TriageInvestigating:
			out.Summary.InvestigatingCount += tally.Count
		case discovery.TriageManaged:
			out.Summary.ManagedCount += tally.Count
		case discovery.TriageDismissed:
			out.Summary.DismissedCount += tally.Count
		case discovery.TriageRemediated:
			out.Summary.RemediatedCount += tally.Count
		case discovery.TriageAcceptedRisk:
			out.Summary.AcceptedRiskCount += tally.Count
		}
	}
	findings, next, err := a.dashboardFindingsPage(ctx, tenantID, ctFindings, page)
	if err != nil {
		return out, err
	}
	for _, f := range findings {
		out.Findings = append(out.Findings, toDiscoveryFindingResponse(f))
	}
	out.NextCursor = next
	sort.Strings(out.WatchedDomains)
	sort.Slice(out.Logs, func(i, j int) bool { return out.Logs[i].URL < out.Logs[j].URL })
	sort.Slice(out.RetiredLogs, func(i, j int) bool { return out.RetiredLogs[i].URL < out.RetiredLogs[j].URL })
	out.Summary.WatchedDomainCount = len(out.WatchedDomains)
	out.Summary.LogCount = len(out.Logs)
	out.Summary.RetiredLogCount = len(out.RetiredLogs)
	return out, nil
}

func addCTConfigToStatus(out *ctMonitoringResponse, raw json.RawMessage) {
	var cfg ctMonitoringSourceConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return
	}
	for _, domain := range cfg.WatchedDomains {
		addString(&out.WatchedDomains, domain)
	}
	for _, logURL := range cfg.Logs {
		addCTLog(&out.Logs, logURL, 0, store.CTPollNever)
	}
}

func addString(values *[]string, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	for _, existing := range *values {
		if existing == value {
			return
		}
	}
	*values = append(*values, value)
}

func addCTLog(logs *[]ctMonitoringLogResponse, logURL string, nextIndex int64, status string) {
	logURL = strings.TrimSpace(logURL)
	if logURL == "" {
		return
	}
	for i := range *logs {
		if (*logs)[i].URL == logURL {
			if nextIndex > (*logs)[i].NextIndex {
				(*logs)[i].NextIndex = nextIndex
			}
			if status != "" {
				(*logs)[i].Status = status
			}
			return
		}
	}
	*logs = append(*logs, ctMonitoringLogResponse{URL: logURL, NextIndex: nextIndex, Status: status})
}

func addCTCheckpoint(logs *[]ctMonitoringLogResponse, checkpoint store.CTCheckpoint) {
	addCTLog(logs, checkpoint.LogURL, checkpoint.NextIndex, checkpoint.LastPollStatus)
	for i := range *logs {
		if (*logs)[i].URL != checkpoint.LogURL {
			continue
		}
		(*logs)[i].LastError = orchestrator.SanitizeDiscoveryRunError(checkpoint.LastPollError)
		(*logs)[i].LastPolledAt = checkpoint.LastPolledAt
		(*logs)[i].RetiredAt = checkpoint.RetiredAt
		return
	}
}
