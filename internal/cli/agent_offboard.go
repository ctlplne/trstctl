// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
)

// offboardedAgent is the agent that "agents offboard" is about to offboard.
func offboardedAgent(cmd Command, path string) (string, bool) {
	if strings.Join(cmd.Name, " ") != "agents offboard" {
		return "", false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/agents/"), "/offboard")
	unescaped, err := url.PathUnescape(id)
	return unescaped, err == nil && unescaped != ""
}

// agentPages bounds how far the list is read to find one agent.
const agentPages = 100

// tellWhatOffboardingLeaves names the sites that only this agent serves, before the operator
// confirms. What cannot be read is said, and never taken as "none".
func tellWhatOffboardingLeaves(ctx context.Context, w io.Writer, id string, list func(url.Values) (int, []byte, error)) {
	cursor := ""
	for range agentPages {
		query := url.Values{"limit": {"200"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		status, body, err := list(query)
		var page struct {
			Agents []struct {
				ID          string `json:"id"`
				Name        string `json:"name"`
				SitesServed struct {
					Count int      `json:"count"`
					Names []string `json:"names"`
				} `json:"sites_served"`
			} `json:"agents"`
			NextCursor string `json:"next_cursor"`
		}
		if ctx.Err() != nil || err != nil || status/100 != 2 || json.Unmarshal(body, &page) != nil {
			break
		}
		for _, agent := range page.Agents {
			if agent.ID != id {
				continue
			}
			if agent.SitesServed.Count == 0 {
				_, _ = fmt.Fprintf(w, "No site depends on agent %s.\n", agent.Name)
				return
			}
			_, _ = fmt.Fprintf(w, "Only agent %s serves %d site(s). Nobody renews them once it is offboarded:\n", agent.Name, agent.SitesServed.Count)
			// The names are identities, which the token may not be allowed to read.
			if len(agent.SitesServed.Names) == 0 {
				_, _ = fmt.Fprintln(w, "  Their names are hidden: this token may not read identities (identities:read). See them in the console under Agents.")
				return
			}
			for _, name := range agent.SitesServed.Names {
				_, _ = fmt.Fprintf(w, "  %s\n", name)
			}
			if more := agent.SitesServed.Count - len(agent.SitesServed.Names); more > 0 {
				_, _ = fmt.Fprintf(w, "  and %d more\n", more)
			}
			return
		}
		if cursor = page.NextCursor; cursor == "" {
			break
		}
	}
	_, _ = fmt.Fprintln(w, "The sites that this agent serves could not be read. Check them in the console under Agents before you offboard it.")
}
