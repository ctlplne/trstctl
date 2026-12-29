// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// The native lists include personal contacts, free text and identifiers
// derived from private inventory paths. Return reconciled counts only.
func mcpOwnershipSummary(tool, kind, id, source, text string, when time.Time, values map[string]string) mcpCallResponse {
	finding := mcpInventoryRecord(kind, id, source, text, when, values)
	result := mcpResult(tool, text, finding.EvidenceIDs, []mcpserver.Finding{finding})
	complete := true
	result.Sufficient = &complete
	return result
}

func mcpOwnerAttribution(tool string, _ mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	invalid := errors.New("inconsistent ownership attribution")
	var snapshot ownershipAttributionResponse
	if json.Unmarshal(raw, &snapshot) != nil || snapshot.GeneratedAt.IsZero() || snapshot.Summary == nil || !slices.Equal(snapshot.Coverage, ownershipAttributionCoverage) {
		return mcpCallResponse{}, invalid
	}
	totals := map[string]int{}
	inferred := 0
	unresolved := 0
	for _, item := range snapshot.Items {
		totals["total"]++
		if item.ID == "" || item.TenantID == "" {
			return mcpCallResponse{}, invalid
		}
		if item.Owner == nil {
			if item.AttributionStatus != "orphaned" {
				return mcpCallResponse{}, invalid
			}
			switch item.AttributionSource {
			case "unresolved_asset_override", "unresolved_owner_id", "unresolved_metadata_owner_id":
				unresolved++
			case "unattributed":
			default:
				return mcpCallResponse{}, invalid
			}
			totals["orphaned"]++
			continue
		}
		if item.Owner.ID == "" || item.Owner.TenantID != item.TenantID || item.AttributionStatus != "attributed" {
			return mcpCallResponse{}, invalid
		}
		switch item.AttributionSource {
		case "asset_override", "owner_id":
		case "metadata_owner", "metadata_vendor", "metadata_owner_id":
			inferred++
		default:
			return mcpCallResponse{}, invalid
		}
		switch store.OwnerKind(item.Owner.Kind) {
		case store.OwnerUser:
			totals["human_owner"]++
		case store.OwnerTeam, store.OwnerService, store.OwnerWorkload, store.OwnerVendor:
		default:
			return mcpCallResponse{}, invalid
		}
		totals["attributed"]++
		totals[item.Owner.Kind]++
	}
	if !maps.Equal(totals, snapshot.Summary) {
		return mcpCallResponse{}, invalid
	}
	attrs := map[string]string{"from_metadata": strconv.Itoa(inferred), "unresolved_references": strconv.Itoa(unresolved)}
	for _, key := range []string{"total", "attributed", "orphaned", "human_owner", "team", "service", "workload", "vendor"} {
		attrs[key] = strconv.Itoa(totals[key])
	}
	text := fmt.Sprintf("%d of %d inventory records have an owner. %d matches use metadata. %d lack an owner, including %d unresolved references. Check attestation and delivery separately.", totals["attributed"], totals["total"], inferred, totals["orphaned"], unresolved)
	text += " This counts every kind of inventory record: " + mcpCountsByKind(snapshot.WithoutOwnerByKind, attrs, "without_owner.") +
		". The certificate health view counts active certificates only, so its figure is smaller."
	attrs["complete"] = strconv.FormatBool(snapshot.Complete)
	if !snapshot.Complete {
		text += " " + incompleteInventoryNotice(snapshot.TruncatedSources)
		attrs["truncated_sources"] = strings.Join(snapshot.TruncatedSources, ",")
	}
	result := mcpOwnershipSummary(tool, "ownership_attribution", "inventory", "ownership/attribution", text, snapshot.GeneratedAt, attrs)
	if !snapshot.Complete {
		insufficient := false
		result.Sufficient = &insufficient
	}
	return result, nil
}

// mcpCountsByKind lists a per-kind count as "kind n" pairs, sorted, and records each
// one as an attribute under prefix. Kinds are the server's own words.
func mcpCountsByKind(counts map[string]int, attrs map[string]string, prefix string) string {
	if len(counts) == 0 {
		return "no record lacks an owner"
	}
	parts := make([]string, 0, len(counts))
	for _, kind := range slices.Sorted(maps.Keys(counts)) {
		if !mcpStateWord.MatchString(kind) {
			continue
		}
		attrs[prefix+kind] = strconv.Itoa(counts[kind])
		parts = append(parts, fmt.Sprintf("%s %d", strings.ReplaceAll(kind, "_", " "), counts[kind]))
	}
	return "without an owner: " + strings.Join(parts, ", ")
}

func validateMCPOwnerQueue(req mcpCallRequest) error {
	if id, filtered := req.Query["owner_id"]; filtered {
		if _, valid := mcpPublicUUID(id); !valid || id == store.ZeroUUID {
			return errStatus(http.StatusBadRequest, "Supply a canonical owner ID or omit the owner filter.")
		}
	}
	return nil
}

func mcpOwnerActions(tool string, req mcpCallRequest, raw []byte) (mcpCallResponse, error) {
	if err := validateMCPOwnerQueue(req); err != nil {
		return mcpCallResponse{}, err
	}
	invalid := errors.New("inconsistent owner remediation queue")
	var queue struct {
		Capability  string                   `json:"capability"`
		Status      string                   `json:"status"`
		GeneratedAt time.Time                `json:"generated_at"`
		Summary     *ownerRemediationSummary `json:"summary"`
		Items       []ownerRemediationAction `json:"items"`
	}
	if json.Unmarshal(raw, &queue) != nil || queue.Status != "served" || queue.Capability != ownerRemediationCapability || queue.GeneratedAt.IsZero() || queue.Items == nil || queue.Summary == nil || *queue.Summary != ownerRemediationSummaryFor(queue.Items) {
		return mcpCallResponse{}, invalid
	}
	selected := req.Query["owner_id"]
	openCritical := 0
	for _, item := range queue.Items {
		if item.OwnerID == "" || (selected != "" && item.OwnerID != selected) || item.Action != "right_size" || !slices.Contains([]string{"critical", "high", "medium", "low"}, item.Severity) {
			return mcpCallResponse{}, invalid
		}
		switch item.Status {
		case "accepted":
			if item.RemediationRunID == "" {
				return mcpCallResponse{}, invalid
			}
		case "open":
			if item.RemediationRunID != "" || item.ConnectorDeliveryID != "" {
				return mcpCallResponse{}, invalid
			}
			if item.Severity == "critical" {
				openCritical++
			}
		default:
			return mcpCallResponse{}, invalid
		}
	}
	s := queue.Summary
	attrs := map[string]string{"total": strconv.Itoa(s.Total), "open": strconv.Itoa(s.Open), "accepted": strconv.Itoa(s.Accepted), "critical": strconv.Itoa(s.Critical), "open_critical": strconv.Itoa(openCritical), "high": strconv.Itoa(s.High), "medium": strconv.Itoa(s.Medium), "low": strconv.Itoa(s.Low)}
	id := "all"
	if selected != "" {
		id = selected
		attrs["owner_id"] = selected
	}
	text := fmt.Sprintf("%d actions are open, including %d critical. %d have been accepted. Check the run and delivery records before treating a change as complete.", s.Open, openCritical, s.Accepted)
	return mcpOwnershipSummary(tool, "owner_remediation", id, "remediation/owner-actions", text, queue.GeneratedAt, attrs), nil
}
