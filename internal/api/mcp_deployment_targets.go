// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

// Read just the public facts. A missing bool must not become a disabled
// connector or an unsuccessful recovery check. Do not copy configuration,
// custom names, revision tokens or raw rollback errors into model context.
type mcpTargetRow struct {
	ID        string `json:"id"`
	Connector string `json:"connector"`
	Enabled   *bool  `json:"enabled"`
	Readiness *struct {
		Model string `json:"model"`
		Ready *bool  `json:"ready"`
	} `json:"rollback_readiness"`
	Paused []string `json:"renewal_paused_identities"`
}

func mcpTargetWindow(req mcpCallRequest) (int, string, error) {
	limit := 20
	if s, ok := req.Query["limit"]; ok {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 100 {
			return 0, "", errStatus(http.StatusBadRequest, "target page size must be between 1 and 100")
		}
		limit = n
	}
	anchor := ""
	if raw, ok := req.Query["cursor"]; ok {
		id, err := decodeCursor(raw)
		if _, valid := mcpPublicUUID(id); err != nil || !valid || id == store.ZeroUUID || encodeCursor(id) != raw {
			return 0, "", errStatus(http.StatusBadRequest, "use a returned deployment target cursor")
		}
		anchor = id
	}
	return limit, anchor, nil
}

func mcpTargetListSelectors(req mcpCallRequest) error {
	_, _, err := mcpTargetWindow(req)
	return err
}

func (row mcpTargetRow) finding(detail bool) (mcpserver.Finding, error) {
	invalid := errors.New("invalid deployment target metadata")
	if _, ok := mcpPublicUUID(row.ID); !ok || row.ID == store.ZeroUUID || row.Connector == "" || row.Enabled == nil {
		return mcpserver.Finding{}, invalid
	}
	family := row.Connector
	if _, ok := connector.ShippedTargetVantage(family); !ok {
		family = "other"
	}
	fields := map[string]string{"target_id": row.ID, "connector": family, "enabled": strconv.FormatBool(*row.Enabled)}
	const summary = "Saved destination settings. Check the served certificate separately."
	if detail {
		ready := row.Readiness
		if ready == nil || ready.Ready == nil {
			return mcpserver.Finding{}, invalid
		}
		switch ready.Model {
		case "host", "re-bind":
		case "none":
			if *ready.Ready {
				return mcpserver.Finding{}, invalid
			}
		default:
			return mcpserver.Finding{}, invalid
		}
		seen := make(map[string]bool, len(row.Paused))
		for _, id := range row.Paused {
			if _, ok := mcpPublicUUID(id); !ok || id == store.ZeroUUID || seen[id] {
				return mcpserver.Finding{}, invalid
			}
			seen[id] = true
		}
		fields["rollback_model"] = ready.Model
		fields["rollback_ready"] = strconv.FormatBool(*ready.Ready)
		fields["paused_identities"] = strconv.Itoa(len(row.Paused))
	}
	return mcpInventoryRecord("deployment_target", row.ID, "deployment_targets", summary, time.Time{}, fields), nil
}

func mcpTargetDetail(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var row mcpTargetRow
	if err := json.Unmarshal(body, &row); err != nil || row.ID != mcpVerificationTarget(req) {
		return mcpCallResponse{}, errors.New("wrong deployment target")
	}
	f, err := row.finding(true)
	if err != nil {
		return mcpCallResponse{}, err
	}
	return (mcpEvidence{text: "Target settings and recorded rollback prerequisites. Check that the target is enabled and verify the served certificate independently.", citations: f.EvidenceIDs, findings: []mcpserver.Finding{f}}).result(tool), nil
}

// The in-process REST bridge has already used the normal route permissions.
// Return only the current window and its boundary rows to the recorder.
// Native REST clients continue to receive the full deployment targets.
func (a *API) listMCPDeploymentTargets(w http.ResponseWriter, r *http.Request, tenantID string) {
	q := r.URL.Query()
	args := map[string]string{}
	for _, key := range []string{"limit", "cursor"} {
		if q.Has(key) {
			args[key] = q.Get(key)
		}
	}
	limit, anchor, err := mcpTargetWindow(mcpCallRequest{Query: args})
	if err != nil {
		a.writeError(w, err)
		return
	}
	window, err := a.store.DeploymentTargetWindow(r.Context(), tenantID, anchor, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if anchor != "" && (len(window) == 0 || window[0].ID != anchor) {
		a.writeError(w, errStatus(http.StatusBadRequest, "deployment target cursor is no longer available, restart at the first page"))
		return
	}
	items := make([]mcpTargetRow, 0, len(window))
	for _, row := range window {
		items = append(items, mcpTargetRow{ID: row.ID, Connector: row.Connector, Enabled: &row.Enabled})
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func mcpTargetPage(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	limit, anchor, err := mcpTargetWindow(req)
	if err != nil {
		return mcpCallResponse{}, err
	}
	var page struct {
		Items []mcpTargetRow `json:"items"`
		Next  string         `json:"next_cursor"`
	}
	if json.Unmarshal(body, &page) != nil || page.Items == nil || page.Next != "" {
		return mcpCallResponse{}, errors.New("invalid deployment target list")
	}
	start := 0
	seen := make(map[string]bool, len(page.Items))
	for index, row := range page.Items {
		if _, ok := mcpPublicUUID(row.ID); !ok || row.ID == store.ZeroUUID || seen[row.ID] {
			return mcpCallResponse{}, errors.New("invalid deployment target ID")
		}
		seen[row.ID] = true
		if row.ID == anchor {
			start = index + 1
		}
	}
	if anchor != "" && start != 1 {
		return mcpCallResponse{}, errors.New("deployment target cursor expired")
	}
	if len(page.Items) > start+limit+1 {
		return mcpCallResponse{}, errors.New("unbounded deployment target window")
	}
	end := min(start+limit, len(page.Items))
	ev := mcpEvidence{text: fmt.Sprintf("%d deployment targets on this page. Enabling a target does not confirm deployment.", end-start)}
	for _, row := range page.Items[start:end] {
		f, err := row.finding(false)
		if err != nil {
			return mcpCallResponse{}, err
		}
		ev.findings = append(ev.findings, f)
		ev.citations = append(ev.citations, f.EvidenceIDs...)
	}
	if end < len(page.Items) {
		ev.nextCursor = encodeCursor(page.Items[end-1].ID)
		ev.truncated = true
		ev.notes = []string{"Use next_cursor as query.cursor to see the next targets."}
	}
	return ev.result(tool), nil
}
