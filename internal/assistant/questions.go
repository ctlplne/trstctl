// SPDX-License-Identifier: BUSL-1.1

// Package assistant says what an AI assistant can be asked. It depends on nothing, so the
// server, the command line and the tests share one table.
package assistant

import "slices"

// Question is one thing that an administrator asks on any day: the tool that
// answers it and the scopes that the whole answer needs. The guide, the command line and
// the tests all read this table.
type Question struct {
	Question string   `json:"question"`
	Tool     string   `json:"tool"`
	Scopes   []string `json:"scopes"`
}

// Questions lists what an assistant can answer, and with which scopes.
func Questions() []Question {
	return []Question{
		{"What expires next?", "rest_list_certificates", []string{"certs:read"}},
		{"Who answers for it, and how do I reach them?", "rest_list_certificates", []string{"certs:read", "owners:read"}},
		{"Which certificates and identities have no owner?", "rest_list_unowned_identities", []string{"certs:read", "identities:read", "owners:read"}},
		{"Which certificate authority issued what?", "rest_list_ca_authorities", []string{"certs:read", "issuers:read"}},
		{"Why did an issue, renewal, installation or delivery fail?", "rest_get_identity", []string{"identities:read", "connectors:read"}},
		{"What changed in a period, and who changed it?", "rest_search_audit", []string{"audit:read"}},
		{"Where is a certificate installed?", "rest_list_certificates", []string{"certs:read", "discovery:read", "agents:read"}},
		{"Which keys are weak?", "weak_key_exposure", []string{"certs:read"}},
		{"Which agent is offline?", "rest_list_agents", []string{"agents:read"}},
		{"What waits for approval?", "rest_list_approval_requests", []string{"access:read"}},
		{"What may a role do?", "rest_list_access_roles", []string{"access:read"}},
		{"Is the installation healthy?", "rest_get_certificate_health", []string{"certs:read", "access:read"}},
		{"Who read a secret?", "rest_search_audit", []string{"audit:read", "secrets:read"}},
		{"What is not ready for post-quantum?", "crypto_inventory", []string{"risk:read", "discovery:read", "certs:read"}},
		{"What should I do first today?", "rest_get_certificate_health", []string{"certs:read", "identities:read", "agents:read", "access:read", "owners:read", "profiles:read"}},
	}
}

// ReadScopes are the scopes of a read-only assistant key: what the everyday tools
// and the questions above need, and nothing that changes anything.
func ReadScopes() []string {
	scopes := []string{"certs:read", "identities:read", "owners:read", "agents:read", "issuers:read", "lifecycle:read",
		"discovery:read", "notifications:read", "audit:read", "risk:read", "nhi:read", "graph:read", "secrets:read", "access:read",
		// What runs: deliveries, managed keys and certificate rules, so no list is short of rows.
		"connectors:read", "keys:read", "profiles:read"}
	for _, question := range Questions() {
		for _, scope := range question.Scopes {
			if !slices.Contains(scopes, scope) {
				scopes = append(scopes, scope)
			}
		}
	}
	return scopes
}
