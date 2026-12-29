// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"strings"

	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// orderedRolloutPermission is what the administrator of the key home has to
// write into the host profile for one copy of the private key. The control plane
// only says it: the file on the host decides, and the receiver key is carried
// from host to host, never through here.
type orderedRolloutPermission struct {
	DestinationID string `json:"destination_id"`
	Agent         string `json:"agent,omitempty"`
	// Device and Entry are empty when the destination's settings name no device;
	// Why then says what to correct. Agent is also empty for a caller who may not
	// read agents.
	Device string `json:"device,omitempty"`
	Entry  string `json:"entry,omitempty"`
	Why    string `json:"why,omitempty"`
}

func (a *API) orderedRolloutPermissions(ctx context.Context, tenantID string, plan orderedrollout.Plan) ([]orderedRolloutPermission, error) {
	copies := plan.Copies()
	if len(copies) == 0 {
		return nil, nil
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, plan.IdentityID)
	if err != nil {
		return nil, err
	}
	current, found, err := a.certificateInService(ctx, tenantID, identity)
	if err != nil {
		return nil, err
	}
	var names []string
	if found {
		if info, err := certinfo.Inspect(current.CertificateDER); err == nil {
			names = orderedrollout.CertificateNames(info)
		} else {
			names = current.SANs
		}
	}
	out := make([]orderedRolloutPermission, 0, len(copies))
	for _, d := range copies {
		agent, err := a.store.GetAgent(ctx, tenantID, d.AgentID)
		if err != nil {
			return nil, err
		}
		one := orderedRolloutPermission{DestinationID: d.TargetID, Agent: agent.Name}
		if device, err := orderedrollout.CopyDevice(d.Connector, d.Config, d.VerifyAddress); err != nil {
			one.Why = err.Error()
		} else {
			one.Device = device
			if len(names) > 0 {
				one.Entry = orderedrollout.KeyCopyEntry(names, device, agent.Name, "")
			}
		}
		out = append(out, one)
	}
	return out, nil
}

// withholdRolloutPermissionAgent takes the agent's name out of a permission, for a
// caller who may not read agents. The entry for the host profile stays, with a
// word in the place of the name.
func withholdRolloutPermissionAgent(p *orderedRolloutPermission) {
	if name, err := json.Marshal(p.Agent); err == nil && p.Agent != "" {
		p.Entry = strings.ReplaceAll(p.Entry, `"agent":`+string(name), `"agent":"NAME-OF-THAT-AGENT"`)
	}
	p.Agent = ""
}
