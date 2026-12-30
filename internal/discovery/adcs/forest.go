// SPDX-License-Identifier: BUSL-1.1

package adcs

import "encoding/json"

// ForestReadIntent asks for one page. CAIndex and AfterRequestID say where
// the page before stopped; page 0 also reads the trusts.
type ForestReadIntent struct {
	ReadID          string   `json:"read_id"`
	ForestID        string   `json:"forest_id"`
	SourceID        string   `json:"source_id"`
	URL             string   `json:"url"`
	ConfigurationDN string   `json:"configuration_dn"`
	BindDN          string   `json:"bind_dn"`
	PasswordRef     string   `json:"password_ref"`
	TLSCARef        string   `json:"tls_ca_ref,omitempty"`
	TLSServerName   string   `json:"tls_server_name,omitempty"`
	CAConfigs       []string `json:"ca_configs"`
	Page            int      `json:"page"`
	CAIndex         int      `json:"ca_index"`
	AfterRequestID  int      `json:"after_request_id"`
	RequiredAgentID string   `json:"required_agent_id"`
}

// MatchesSource checks the directory, bind and trust settings of one queued
// page. A reference can remain the same when its destination or relay changes.
func (p ForestReadIntent) MatchesSource(raw json.RawMessage) bool {
	current, err := ResolveInventoryIntent(raw)
	return err == nil && current.RequiredAgentID != "" && p.RequiredAgentID == current.RequiredAgentID &&
		p.URL == current.URL && p.ConfigurationDN == current.ConfigurationDN &&
		p.BindDN == current.BindDN && p.PasswordRef == current.PasswordRef &&
		p.TLSCARef == current.TLSCARef && p.TLSServerName == current.TLSServerName
}
