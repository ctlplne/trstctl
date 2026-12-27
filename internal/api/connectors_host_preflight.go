// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/store"
)

// requireTargetHostProfileUsable applies RequireHostAgentProfileUsable to a
// target routed to a host agent (B7). Targets with no host assignment, and
// assignments the store cannot resolve here, pass: the existing admission
// paths own those answers.
func (a *API) requireTargetHostProfileUsable(ctx context.Context, tenantID string, target store.DeploymentTarget, work string) error {
	agentID, err := connector.TargetHostAgentID(target.Config)
	if err != nil || agentID == "" {
		return nil
	}
	agent, err := a.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return nil
	}
	return RequireHostAgentProfileUsable(agent, work)
}

// hostPathKeys are the settings of a destination that name a file the host agent writes.
var hostPathKeys = []string{"cert_path", "key_path", "chain_path", "bundle_path", "fullchain_path", "ca_path"}

// requireTargetPathsAllowed refuses, before anything is queued, a path that the host's agent says
// it may not write. An agent that reports no folders is not asked: the host decides when the job
// runs, as it always did.
func (a *API) requireTargetPathsAllowed(ctx context.Context, tenantID string, target endpointBindingTargetSummary) error {
	agentID, err := connector.TargetHostAgentID(target.Config)
	if err != nil || agentID == "" || a.store == nil {
		return nil
	}
	agent, err := a.store.GetAgent(ctx, tenantID, agentID)
	if err != nil {
		return nil
	}
	return refuseOutsideHostRoots(agent.Name, AgentReportedHostRoots(agent), target.Config)
}

func refuseOutsideHostRoots(agentName string, roots []string, config json.RawMessage) error {
	key, file := pathOutsideHostRoots(roots, config)
	if file == "" {
		return nil
	}
	return errStatus(http.StatusUnprocessableEntity, fmt.Sprintf(
		"%s %s is outside the folders that host agent %s may write in (%s). Use a path inside one of them, or add the folder to allowed_roots in the host's execution profile and restart the agent; nothing was queued or changed",
		key, file, agentName, strings.Join(roots, ", ")))
}

// pathOutsideHostRoots is the first setting of a destination that names a file outside the
// folders, or two empty strings. An agent that reports no folders is not judged.
func pathOutsideHostRoots(roots []string, config json.RawMessage) (string, string) {
	var settings map[string]any
	if len(roots) == 0 || json.Unmarshal(config, &settings) != nil {
		return "", ""
	}
	for _, key := range hostPathKeys {
		file, _ := settings[key].(string)
		if file = strings.TrimSpace(file); file != "" && !pathInsideAny(file, roots) {
			return key, file
		}
	}
	return "", ""
}

// pathInsideAny compares paths of the host, which may run Windows while the control plane does not.
func pathInsideAny(file string, roots []string) bool {
	clean := hostPathForm(file)
	for _, root := range roots {
		folder := strings.TrimSuffix(hostPathForm(root), "/")
		if clean == folder || strings.HasPrefix(clean, folder+"/") {
			return true
		}
	}
	return false
}

// hostPathForm cleans a path of a host. A Windows path, C:\Certs or \\server\share, is compared with
// forward slashes and without regard to case, as Windows does.
func hostPathForm(name string) string {
	drive := len(name) > 1 && name[1] == ':' && (name[0]|0x20) >= 'a' && (name[0]|0x20) <= 'z'
	if drive || strings.HasPrefix(name, `\\`) {
		name = strings.ToLower(strings.ReplaceAll(name, `\`, "/"))
	}
	return path.Clean(name)
}
