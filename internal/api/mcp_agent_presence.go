// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/store"
)

func mcpAgentSelectors(req mcpCallRequest) error {
	// The shared query helper trims values. Reject selectors that would turn
	// an exact lookup into a different name or an unrestricted first page.
	for _, value := range req.Query {
		if value == "" || strings.TrimSpace(value) != value {
			return errStatus(http.StatusBadRequest, "Omit blank agent filters and leading or trailing spaces.")
		}
	}
	if limit, set := req.Query["limit"]; set {
		if n, err := strconv.Atoi(limit); err != nil || n < 1 || n > 100 {
			return errStatus(http.StatusBadRequest, "query.limit must be an integer between 1 and 100")
		}
	}
	if cursor := req.Query["cursor"]; cursor != "" {
		if req.Query["name"] != "" || mcpAgentCursorID(cursor) == "" {
			return errStatus(http.StatusBadRequest, "Use a returned agent cursor without a name.")
		}
	}
	return nil
}

// A cursor can only carry the native creation timestamp and the last agent UUID.
func mcpAgentCursorID(cursor string) string {
	at, id, err := decodeAgentCursor(cursor)
	if err != nil || at == nil || at.IsZero() || id == store.ZeroUUID {
		return ""
	}
	if _, ok := mcpPublicUUID(id); !ok || cursor != encodeAgentCursor(store.Agent{CreatedAt: *at, ID: id}) {
		return ""
	}
	return id
}

// GET /agents checks access and evaluates all heartbeats at one instant. Never
// infer liveness from an agent-supplied status, local clock or build string.
func mcpAgentPage(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var page struct {
		Agents []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Presence struct {
				State       string    `json:"state"`
				Online      *bool     `json:"online"`
				EvaluatedAt time.Time `json:"evaluated_at"`
			} `json:"presence"`
		} `json:"agents"`
		NextCursor string `json:"next_cursor"`
	}
	invalid := errors.New("invalid agent presence page")
	limit, err := strconv.Atoi(req.Query["limit"])
	name := req.Query["name"]
	if err != nil || limit < 1 || limit > 100 || json.Unmarshal(body, &page) != nil ||
		page.Agents == nil || len(page.Agents) > limit || (name != "" && len(page.Agents) > 1) {
		return mcpCallResponse{}, invalid
	}
	more := page.NextCursor != ""
	if more != (name == "" && len(page.Agents) == limit) ||
		(more && mcpAgentCursorID(page.NextCursor) != page.Agents[len(page.Agents)-1].ID) {
		return mcpCallResponse{}, invalid
	}
	findings := make([]mcpserver.Finding, 0, len(page.Agents))
	var refs []string
	seen := make(map[string]bool, len(page.Agents))
	for _, agent := range page.Agents {
		p := agent.Presence
		if _, ok := mcpPublicUUID(agent.ID); !ok || agent.ID == store.ZeroUUID || seen[agent.ID] ||
			(name != "" && name != agent.Name) || p.Online == nil || *p.Online != (p.State == agentPresenceOnline) ||
			p.EvaluatedAt.IsZero() || !p.EvaluatedAt.Equal(page.Agents[0].Presence.EvaluatedAt) {
			return mcpCallResponse{}, invalid
		}
		seen[agent.ID] = true
		switch p.State {
		case agentPresenceOnline, agentPresenceStale, agentPresenceUnreported, agentPresenceOffboarded, agentPresenceClockSkew:
		default:
			return mcpCallResponse{}, invalid
		}
		f := mcpInventoryRecord("agent_presence", agent.ID, "agents", "Agent presence was "+p.State+" when evaluated.",
			p.EvaluatedAt, map[string]string{"agent_id": agent.ID, "state": p.State, "online": strconv.FormatBool(*p.Online)})
		if agent.Name != "" {
			f.Attributes["name"] = mcpQuoted(agent.Name)
			listQuoted(f.Attributes, []string{"name"})
		}
		findings = append(findings, f)
		refs = append(refs, f.EvidenceIDs...)
	}
	complete := !more
	text := fmt.Sprintf("This page lists %d agents.", len(findings))
	if len(findings) == 1 {
		text = "This page lists one agent."
	}
	result := mcpResult(tool, text, refs, findings)
	result.NextCursor, result.Truncated, result.Sufficient = page.NextCursor, more, &complete
	return result, nil
}
