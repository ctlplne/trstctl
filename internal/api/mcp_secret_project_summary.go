// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// Count only the project records included in this caller's REST response.
// A restricted environment can have secrets even when its visible list is empty.
func mcpSecretProjectSummary(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var project struct {
		Slug         string `json:"slug"`
		Environments []struct {
			Slug       string `json:"slug"`
			Restricted *bool  `json:"restricted"`
			Access     string `json:"access"`
			Secrets    []struct {
				Version int    `json:"version"`
				OwnerID string `json:"owner_id"`
			} `json:"secrets"`
		} `json:"environments"`
	}
	bad := errors.New("invalid secret project inventory")
	if err := json.Unmarshal(body, &project); err != nil || !secretProjectSlug.MatchString(project.Slug) || project.Slug != mcpPlanProject(req) || len(project.Environments) == 0 || len(project.Environments) > secretProjectEnvironmentLimit {
		return mcpCallResponse{}, bad
	}
	hidden, visible, noOwner, capped := 0, 0, 0, 0
	seen := make(map[string]bool)
	for _, env := range project.Environments {
		if seen[env.Slug] || !secretProjectSlug.MatchString(env.Slug) || env.Restricted == nil || env.Secrets == nil || len(env.Secrets) > secretProjectSecretListLimit {
			return mcpCallResponse{}, bad
		}
		seen[env.Slug] = true
		switch env.Access {
		case "restricted":
			if !*env.Restricted || len(env.Secrets) != 0 {
				return mcpCallResponse{}, bad
			}
			hidden++
			continue
		case "member", "open":
			if *env.Restricted != (env.Access == "member") {
				return mcpCallResponse{}, bad
			}
		default:
			return mcpCallResponse{}, bad
		}
		if len(env.Secrets) == secretProjectSecretListLimit {
			capped++
		}
		visible += len(env.Secrets)
		for _, item := range env.Secrets {
			if item.Version <= 0 {
				return mcpCallResponse{}, bad
			}
			if item.OwnerID == "" {
				noOwner++
			}
		}
	}
	attrs := map[string]string{"environments": strconv.Itoa(len(project.Environments)), "hidden_environments": strconv.Itoa(hidden), "visible_secrets": strconv.Itoa(visible), "visible_without_owner": strconv.Itoa(noOwner), "capped_environments": strconv.Itoa(capped)}
	text := fmt.Sprintf("This project has %d visible secrets. Of those, %d lack an owner ID.", visible, noOwner)
	if hidden > 0 {
		text += fmt.Sprintf(" Contents remain unknown for %d restricted environments.", hidden)
	}
	if capped > 0 {
		text += " At least one environment reached the listing limit. Visible counts are lower bounds."
	}
	finding := mcpInventoryRecord("secret_project_summary", "requested", "secret_projects", text, time.Now().UTC(), attrs)
	result := mcpResult(tool, text, finding.EvidenceIDs, []mcpserver.Finding{finding})
	result.Truncated = capped > 0
	complete := hidden == 0 && capped == 0
	result.Sufficient = &complete
	return result, nil
}
