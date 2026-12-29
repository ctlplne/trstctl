// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// Only copy declared flags. In particular a missing flag does not prove the
// setting was off. Human names, private notes and raw policy evidence stay out.
func mcpSettingFlags(raw json.RawMessage, fields ...string) (map[string]string, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, err
	}
	attrs := make(map[string]string, len(fields))
	for _, key := range fields {
		value := string(obj[key])
		if value != "true" && value != "false" {
			return nil, errors.New("missing or invalid setting")
		}
		attrs[key] = value
	}
	return attrs, nil
}

func mcpTenantSetup(raw json.RawMessage) (mcpserver.Finding, error) {
	attrs, err := mcpSettingFlags(raw, "organization_named", "guide_complete", "first_workload_certificate", "key_backup_confirmed", "agent_seen", "ca_configured", "second_administrator", "identity_provider_configured")
	if err != nil {
		return mcpserver.Finding{}, err
	}
	return mcpInventoryRecord("tenant_setup", "current", "setup_checklist", "Check the first workload certificate separately from guide completion. Backup confirmation records the operator's statement.", time.Time{}, attrs), nil
}

func mcpKeyGeneration(raw json.RawMessage) (mcpserver.Finding, error) {
	attrs, err := mcpSettingFlags(raw, "enabled", "decided")
	if err != nil {
		return mcpserver.Finding{}, err
	}
	var state struct {
		Active *int64 `json:"control_plane_identities"`
	}
	if json.Unmarshal(raw, &state) != nil || state.Active == nil || *state.Active < 0 {
		return mcpserver.Finding{}, errors.New("invalid control-plane identity count")
	}
	attrs["control_plane_identities"] = strconv.FormatInt(*state.Active, 10)
	return mcpInventoryRecord("key_generation", "current", "control_plane_keygen", "Active certificates with centrally generated keys need this setting for renewal.", time.Time{}, attrs), nil
}

func mcpSingleOperator(raw json.RawMessage) (mcpserver.Finding, error) {
	attrs, err := mcpSettingFlags(raw, "configured", "enabled", "available", "sole_operator_standing", "zero_trust_approval")
	if err != nil {
		return mcpserver.Finding{}, err
	}
	var extra struct {
		Approval *bool `json:"secret_change_approval_required"`
	}
	if err := json.Unmarshal(raw, &extra); err != nil {
		return mcpserver.Finding{}, err
	}
	if extra.Approval != nil {
		attrs["secret_change_approval_required"] = strconv.FormatBool(*extra.Approval)
	}
	return mcpInventoryRecord("single_operator", "current", "single_operator", "Check sole_operator_standing for effective authority. An enabled setting alone cannot grant that authority.", time.Time{}, attrs), nil
}
