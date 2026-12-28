// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/inspectiondiscovery"
)

// validateInspectionSource checks a firewall inspection source when it is saved:
// its settings, and that its relay is an enrolled network agent.
func (a *API) validateInspectionSource(ctx context.Context, tenantID string, config json.RawMessage) error {
	cfg, err := inspectiondiscovery.DecodeConfig(config)
	if err != nil {
		return errStatusFrom(http.StatusBadRequest, err)
	}
	agent, err := a.store.GetAgent(ctx, tenantID, cfg.RelayAgentID)
	if err != nil || agent.Status == "offboarded" || !sourceKindsContain(agent.Roles, inspectiondiscovery.RequiredRole) {
		return errStatus(http.StatusBadRequest, "relay_agent_id must name an active network-role agent")
	}
	return nil
}

// inspectionPlaces names the firewalls that also hold a certificate, such as
// "also held by the firewall fw-1, rule inbound-web".
func (a *API) inspectionPlaces(ctx context.Context, tenantID, fingerprint string) ([]certificatePlace, error) {
	holders, err := a.store.ListInspectionHolders(ctx, tenantID, strings.ToLower(fingerprint), inspectiondiscovery.FindingKind)
	if err != nil {
		return nil, err
	}
	var out []certificatePlace
	for _, holder := range holders {
		var held struct {
			Firewall, Serial, Vsys, Rule string
		}
		if err := json.Unmarshal(holder.Metadata, &held); err != nil {
			return nil, err
		}
		firewall := held.Firewall
		if firewall == "" {
			firewall = held.Serial
		}
		out = append(out, certificatePlace{Source: "firewall", Address: firewall + " " + held.Vsys,
			Server: "firewall " + firewall + ", rule " + held.Rule, SeenAt: holder.ObservedAt})
	}
	return out, nil
}
