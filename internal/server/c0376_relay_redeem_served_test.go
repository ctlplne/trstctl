// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/mdm"
	"trstctl.com/trstctl/internal/revocationhealth"
	"trstctl.com/trstctl/internal/store"
)

// C0376: an MDM schedule's token and a discovery source's bind credential are
// redeemed under the read authority of the member who saved them. When that member loses the secret, the relay's next
// attempt — sync or check-in — gets nothing, and a job that no longer matches
// the schedule gets nothing either.
func TestC0376RelayStopsAfterConfigurerLosesSecretRead(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "mdm-admin", "access:write", "certs:write", "secrets:read", "secrets:write", "discovery:write", "discovery:read")
	leaver := seedScopedTokenSubject(t, h.store, h.tenant, "mdm-leaver", "certs:write", "secrets:read", "secrets:write", "discovery:write", "discovery:read")
	call := func(tok, method, path, key string, body any, want int) {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, tok, key, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
	}
	const relayID = "44444444-4444-4444-8444-44444444c376"
	now := time.Now().UTC()
	if err := h.store.UpsertAgent(t.Context(), store.Agent{ID: relayID, TenantID: h.tenant, Name: "c0376-network-relay", Status: "active", Roles: []string{"network"}, LastSeenAt: &now}); err != nil {
		t.Fatal(err)
	}
	call(admin, http.MethodPost, "/api/v1/secrets/projects", "c0376-project", map[string]any{"admins": []string{"mdm-admin"},
		"slug": "mdmvault", "environments": []any{map[string]any{"slug": "prod", "restricted": true}},
	}, http.StatusCreated)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/mdmvault/members/mdm-leaver", "c0376-member",
		map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/mdmvault/members/mdm-admin", "c0376-admin-member",
		map[string]any{"role": "admin", "environments": []string{"prod"}}, http.StatusOK)
	call(leaver, http.MethodPost, "/api/v1/secrets/store", "c0376-secret", map[string]any{
		"name": "mdmvault/prod/token", "value": "mdm-canary-v1",
	}, http.StatusCreated)
	body := map[string]any{ // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
		"mdm": "jamf", "base_url": "https://mdm.example.test", "token_ref": "secret://mdmvault/prod/token",
		"interval_seconds": 3600, "enabled": true, "execution": "relay", "required_agent_id": relayID,
	}
	call(leaver, http.MethodPut, "/api/v1/mdm/poll-schedule", "c0376-schedule", body, http.StatusOK)
	schedule, found, err := h.store.GetMDMPollSchedule(t.Context(), h.tenant, mdm.MDMJamf)
	if err != nil || !found || schedule.ConfiguredBy != "mdm-leaver" {
		t.Fatalf("stored schedule = %+v found=%t err=%v; want the saving member recorded", schedule, found, err)
	}
	resolver := relayCredentialResolver{store: h.store, kek: h.kek, tenantCrypto: h.srv.tenantCrypto}
	redeem := func(kind string, intent any) error {
		t.Helper()
		payload, err := json.Marshal(intent)
		if err != nil {
			t.Fatal(err)
		}
		material, err := resolver.resolveJobCredential(t.Context(), h.tenant, store.AgentJobForRedemption{Destination: kind, Payload: payload})
		if err == nil {
			material.wipe()
		}
		return err
	}
	sync := mdm.SyncIntent{MDM: schedule.MDM, BaseURL: schedule.BaseURL, TokenRef: schedule.TokenRef, RequiredAgentID: schedule.RequiredAgentID}
	checkIn := relay.MDMCheckInIntent{ID: "c0376-check-in", MDM: schedule.MDM, BaseURL: schedule.BaseURL, TokenRef: schedule.TokenRef,
		DeviceID: "12", RequiredAgentID: schedule.RequiredAgentID}
	for kind, intent := range map[string]any{"mdm.sync": sync, relay.KindMDMCheckIn: checkIn} {
		if err := redeem(kind, intent); err != nil {
			t.Fatalf("authorized %s could not redeem: %v", kind, err)
		}
	}
	// The same rule holds for a discovery source's bind credential.
	sourceBody := map[string]any{"name": "c0376-adcs", "kind": "adcs", "config": map[string]any{ // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
		"url": "ldaps://dc.example.test", "configuration_dn": "CN=Configuration,DC=example", "bind_dn": "CN=reader,DC=example",
		"password_ref": "secret://mdmvault/prod/token", "relay_agent_id": relayID}}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/discovery/sources", leaver, "c0376-source", sourceBody)
	var source struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(raw, &source) != nil || source.ID == "" {
		t.Fatalf("create AD CS source: HTTP %d %s", status, raw)
	}
	inventory := map[string]any{"source_id": source.ID, "password_ref": "secret://mdmvault/prod/token"} // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
	if err := redeem("adcs.inventory", inventory); err != nil {
		t.Fatalf("authorized adcs.inventory could not redeem: %v", err)
	}
	if err := redeem("adcs.inventory", map[string]any{"source_id": source.ID, "password_ref": "secret://mdmvault/prod/other"}); !errors.Is(err, credref.ErrReadAuthorityRevoked) { // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
		t.Fatalf("an inventory job naming a reference its source does not hold redeemed: %v", err)
	}
	elsewhere := sync
	elsewhere.BaseURL = "https://attacker.example.test"
	if err := redeem("mdm.sync", elsewhere); !errors.Is(err, credref.ErrReadAuthorityRevoked) {
		t.Fatalf("a job naming another endpoint redeemed the schedule's token: %v", err)
	}

	call(admin, http.MethodDelete, "/api/v1/secrets/projects/mdmvault/members/mdm-leaver", "c0376-remove", nil, http.StatusOK)
	call(admin, http.MethodPut, "/api/v1/secrets/store/mdmvault/prod/token", "c0376-rotate", map[string]any{"value": "mdm-canary-v2"}, http.StatusOK)
	for kind, intent := range map[string]any{"mdm.sync": sync, relay.KindMDMCheckIn: checkIn} {
		if err := redeem(kind, intent); !errors.Is(err, credref.ErrReadAuthorityRevoked) {
			t.Fatalf("%s redeemed a rotated secret after its configurer lost read: %v", kind, err)
		}
	}
	if err := redeem("adcs.inventory", inventory); !errors.Is(err, credref.ErrReadAuthorityRevoked) {
		t.Fatalf("adcs.inventory redeemed a rotated secret after its source's configurer lost read: %v", err)
	}

	// A member who can still read the secret saves the schedule again.
	call(admin, http.MethodPut, "/api/v1/mdm/poll-schedule", "c0376-resave", body, http.StatusOK)
	if err := redeem("mdm.sync", sync); err != nil {
		t.Fatalf("the schedule saved again by a current reader could not redeem: %v", err)
	}
	body["enabled"] = false
	call(admin, http.MethodPut, "/api/v1/mdm/poll-schedule", "c0376-disable", body, http.StatusOK)
	if err := redeem("mdm.sync", sync); !errors.Is(err, credref.ErrReadAuthorityRevoked) {
		t.Fatalf("a disabled schedule's queued job redeemed its token: %v", err)
	}
}

// TestC0376RevocationProbeLDAPBatchFollowsSourceConfigurer proves an LDAP
// revocation-probe batch redeems the AD CS bind credential only while the
// member who saved the source can still read it, and not for a reference the
// source does not hold.
func TestC0376RevocationProbeLDAPBatchFollowsSourceConfigurer(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "probe-admin", "access:write", "secrets:read", "secrets:write", "discovery:write", "discovery:read")
	leaver := seedScopedTokenSubject(t, h.store, h.tenant, "probe-leaver", "secrets:read", "secrets:write", "discovery:write", "discovery:read")
	call := func(tok, method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, tok, key, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	const relayID = "44444444-4444-4444-8444-44444444c377"
	now := time.Now().UTC()
	if err := h.store.UpsertAgent(t.Context(), store.Agent{ID: relayID, TenantID: h.tenant, Name: "c0376-probe-relay", Status: "active", Roles: []string{"network"}, LastSeenAt: &now}); err != nil {
		t.Fatal(err)
	}
	call(admin, http.MethodPost, "/api/v1/secrets/projects", "c0376p-project", map[string]any{"admins": []string{"probe-admin"},
		"slug": "probevault", "environments": []any{map[string]any{"slug": "prod", "restricted": true}},
	}, http.StatusCreated)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/probevault/members/probe-leaver", "c0376p-member",
		map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/probevault/members/probe-admin", "c0376p-admin",
		map[string]any{"role": "admin", "environments": []string{"prod"}}, http.StatusOK)
	call(leaver, http.MethodPost, "/api/v1/secrets/store", "c0376p-secret", map[string]any{
		"name": "probevault/prod/bind", "value": "bind-v1",
	}, http.StatusCreated)
	raw := call(leaver, http.MethodPost, "/api/v1/discovery/sources", "c0376p-source", map[string]any{"name": "c0376p-adcs", "kind": "adcs", "config": map[string]any{ // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
		"url": "ldaps://dc.example.test", "configuration_dn": "CN=Configuration,DC=example", "bind_dn": "CN=reader,DC=example",
		"password_ref": "secret://probevault/prod/bind", "relay_agent_id": relayID}}, http.StatusCreated)
	var source struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &source) != nil || source.ID == "" {
		t.Fatalf("create source: %s", raw)
	}
	resolver := relayCredentialResolver{store: h.store, kek: h.kek, tenantCrypto: h.srv.tenantCrypto}
	redeem := func(ref string) error {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"id": "probe", "ldap_binding": map[string]any{"source_id": source.ID, "password_ref": ref}})
		if err != nil {
			t.Fatal(err)
		}
		material, err := resolver.resolveJobCredential(t.Context(), h.tenant, store.AgentJobForRedemption{Destination: revocationhealth.JobKind, Payload: payload})
		if err == nil {
			material.wipe()
		}
		return err
	}
	const bound = "secret://probevault/prod/bind" // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
	if err := redeem(bound); err != nil {
		t.Fatalf("authorized LDAP probe batch could not redeem: %v", err)
	}
	if err := redeem("secret://probevault/prod/other"); !errors.Is(err, credref.ErrReadAuthorityRevoked) { // #nosec G101 -- logical fixture reference, no value is real (CWE-798)
		t.Fatalf("a probe batch naming a reference its source does not hold redeemed: %v", err)
	}
	call(admin, http.MethodDelete, "/api/v1/secrets/projects/probevault/members/probe-leaver", "c0376p-remove", nil, http.StatusOK)
	if err := redeem(bound); !errors.Is(err, credref.ErrReadAuthorityRevoked) {
		t.Fatalf("LDAP probe batch redeemed after the source's configurer lost read: %v", err)
	}
}
