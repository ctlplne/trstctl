// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// TestServedC0062RestrictedEnvironmentCoversDecoysSyncPreviewAndSchedules proves
// the decoy-secret, secret-sync preview and rotation-schedule routes treat a
// restricted environment like the secret routes do: a caller with tenant-wide
// secrets:write who is not a member sees the secret as missing and cannot
// mark it as a decoy, pause its schedule or read its schedule.
func TestServedC0062RestrictedEnvironmentCoversDecoysSyncPreviewAndSchedules(t *testing.T) {
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	registerServedTenant(t, h, "C0062 restricted environment tenant")
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "c0062-admin", "secrets:read", "secrets:write", "access:write")
	member := seedScopedTokenSubject(t, h.store, h.tenant, "c0062-member", "secrets:read", "secrets:write")
	outsider := seedScopedTokenSubject(t, h.store, h.tenant, "c0062-outsider", "secrets:read", "secrets:write")

	call := func(tok, method, path string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, method, path, tok, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	call(admin, http.MethodPost, "/api/v1/secrets/projects", map[string]any{"admins": []string{"c0062-admin"}, "slug": "c0062", "name": "Payments", "environments": []any{
		map[string]any{"slug": "prod", "name": "Production", "restricted": true},
	}}, http.StatusCreated)
	call(admin, http.MethodPut, "/api/v1/secrets/projects/c0062/members/c0062-member", map[string]any{"role": "developer", "environments": []string{"prod"}}, http.StatusOK)
	const name = "c0062/prod/db/password"
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", member, "c0062-put",
		map[string]any{"name": name, "value": "prod-db-secret"}); status != http.StatusCreated {
		t.Fatalf("member writes prod: HTTP %d %s", status, raw)
	}

	// Decoys: a non-member cannot plant one, a member can, and the non-member
	// neither lists, reads nor retires it.
	register := map[string]any{"secret_name": name, "name": "c0062 bait", "placement": "repo"}
	call(outsider, http.MethodPost, "/api/v1/secrets/honeytokens/secrets", register, http.StatusNotFound)
	var decoy struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(call(member, http.MethodPost, "/api/v1/secrets/honeytokens/secrets", register, http.StatusCreated), &decoy); err != nil || decoy.ID == "" {
		t.Fatalf("member decoy = %+v (%v)", decoy, err)
	}
	if out := call(outsider, http.MethodGet, "/api/v1/secrets/honeytokens/secrets", nil, http.StatusOK); strings.Contains(string(out), name) {
		t.Fatalf("a non-member's decoy list names the restricted secret: %s", out)
	}
	call(outsider, http.MethodGet, "/api/v1/secrets/honeytokens/secrets/"+decoy.ID, nil, http.StatusNotFound)
	call(outsider, http.MethodPost, "/api/v1/secrets/honeytokens/secrets/"+decoy.ID+"/retire", nil, http.StatusNotFound)
	call(member, http.MethodGet, "/api/v1/secrets/honeytokens/secrets/"+decoy.ID, nil, http.StatusOK)

	// Sync preview answers a non-member as for a missing secret.
	preview := map[string]any{"name": name, "target": "nowhere", "remote_key": "k"}
	if status, raw := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/syncs/preview", outsider, preview); status == http.StatusOK || strings.Contains(string(raw), "prod-db-secret") {
		t.Fatalf("a non-member's sync preview of the restricted secret: HTTP %d %s", status, raw)
	}

	// Rotation schedules: invisible to, and immovable by, a non-member.
	const scheduleID = "dae27b65-5eda-4ca9-a655-fd6153570362"
	if _, err := h.srv.orch.UpsertSecretRotationSchedule(t.Context(), h.tenant, store.SecretRotationSchedule{
		ID: scheduleID, Name: "c0062-schedule", Provider: "historical-static",
		Key: name, OldRef: "static-v1", IntervalSeconds: 3600,
		ReferenceProviderType: store.SecretRotationScheduleNativeReference,
		Enabled:               true, NextRunAt: time.Now().UTC().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	if out := call(outsider, http.MethodGet, "/api/v1/secrets/rotation-schedules", nil, http.StatusOK); strings.Contains(string(out), scheduleID) {
		t.Fatalf("a non-member's schedule list names the restricted schedule: %s", out)
	}
	call(outsider, http.MethodGet, "/api/v1/secrets/rotation-schedules/"+scheduleID, nil, http.StatusNotFound)
	call(outsider, http.MethodPost, "/api/v1/secrets/rotation-schedules/"+scheduleID+"/pause", nil, http.StatusNotFound)
	call(member, http.MethodGet, "/api/v1/secrets/rotation-schedules/"+scheduleID, nil, http.StatusOK)
}
