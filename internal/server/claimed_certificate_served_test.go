// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A certificate that was found and claimed has an identity that manages it. One
// certificate has one responsible person, so giving the certificate to another
// owner takes the identity along, unless somebody asks for two owners.
func TestServedOwnerAssignmentMovesTheClaimingIdentityAlong(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	admin := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "certs:read")
	now := time.Now().UTC().Truncate(time.Microsecond)
	soon := now.Add(48 * time.Hour)
	const (
		oldOwner   = "73737373-0000-4000-8000-000000000001"
		newOwner   = "73737373-0000-4000-8000-000000000002"
		identityID = "73737373-0000-4000-8000-000000000003"
		sourceID   = "73737373-0000-4000-8000-000000000004"
		runID      = "73737373-0000-4000-8000-000000000005"
		findingID  = "73737373-0000-4000-8000-000000000006"
		fp         = "fp-claimed-listener"
	)
	managed := identityID
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		for id, name := range map[string]string{oldOwner: "Ana", newOwner: "Ben"} {
			if err := h.store.ApplyOwnerCreatedTx(ctx, tx, store.Owner{ID: id, TenantID: h.tenant, Kind: "team", Name: name, CreatedAt: now}); err != nil {
				return err
			}
		}
		if err := h.store.ApplyIdentityCreatedTx(ctx, tx, store.Identity{ID: identityID, TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "claimed.example.test", OwnerID: oldOwner, Status: "requested", CreatedAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: h.tenant, Kind: "network", Name: "listeners", Config: []byte(`{"targets":["127.0.0.1:10443"]}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: h.tenant, SourceID: sourceID, Status: "queued", RequestedBy: "test", CreatedAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: findingID, TenantID: h.tenant, RunID: runID, SourceID: sourceID, Kind: "certificate", Ref: "127.0.0.1:10443", Provenance: "network", Fingerprint: fp, Metadata: []byte(`{}`), DiscoveredAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoveryFindingTriageChangedTx(ctx, tx, store.DiscoveryFindingTriageChange{TenantID: h.tenant, FindingID: findingID, Status: "managed", ManagedIdentityID: &managed, Actor: "operator", Reason: "take over", ChangedAt: now}); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	old := oldOwner
	recorded, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{OwnerID: &old, Subject: "CN=claimed.example.test", SANs: []string{"claimed.example.test"},
		Issuer: "CN=Old CA", Serial: "01", Fingerprint: fp, KeyAlgorithm: "RSA-2048", NotBefore: &now, NotAfter: &soon, Source: "discovery:network"})
	if err != nil {
		t.Fatal(err)
	}
	certID := recorded.ID
	assign := func(key string, extra map[string]any) (int, []byte) {
		body := map[string]any{"owner_id": newOwner, "inventory_ids": []string{"certificate/" + certID}, "reason": "Ben answers for this certificate"}
		for k, v := range extra {
			body[k] = v
		}
		return secretsReqKey(t, h, http.MethodPost, "/api/v1/ownership/assignments", admin, key, body)
	}
	identityOwner := func() string {
		t.Helper()
		identity, err := h.store.GetIdentity(ctx, h.tenant, identityID)
		if err != nil {
			t.Fatal(err)
		}
		return identity.OwnerID
	}
	var got struct {
		Assigned     []string `json:"assigned"`
		AlsoAssigned []string `json:"also_assigned"`
	}
	status, body := assign("owner-preview", map[string]any{"preview": true})
	if status != http.StatusOK || json.Unmarshal(body, &got) != nil || !slices.Equal(got.AlsoAssigned, []string{"identity/" + identityID}) || identityOwner() != oldOwner {
		t.Fatalf("preview: HTTP %d %s; want the identity named and nothing changed", status, body)
	}
	status, body = assign("owner-certificate-only", map[string]any{"certificate_only": true})
	if status != http.StatusOK || strings.Contains(string(body), identityID) || identityOwner() != oldOwner {
		t.Fatalf("certificate_only: HTTP %d %s; want the identity left with its owner", status, body)
	}
	status, body = assign("owner-together", nil)
	got.Assigned, got.AlsoAssigned = nil, nil
	if status != http.StatusOK || json.Unmarshal(body, &got) != nil || !slices.Contains(got.Assigned, "identity/"+identityID) || !slices.Contains(got.Assigned, "certificate/"+certID) || identityOwner() != newOwner {
		t.Fatalf("assignment: HTTP %d %s; want the certificate and its identity with the new owner", status, body)
	}
	cert, err := h.store.GetCertificate(ctx, h.tenant, certID)
	if err != nil || cert.OwnerID == nil || *cert.OwnerID != newOwner {
		t.Fatalf("certificate owner after the assignment: %v %v", cert.OwnerID, err)
	}
}

// An identity that never issued a certificate takes a profile by the reviewed
// command, the preview changes nothing, and a retired identity refuses it.
func TestServedIdentityProfileCommandPreviewsAndChanges(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	admin := seedScopedToken(t, h.store, h.tenant, "owners:write", "profiles:write", "identities:read", "identities:write")
	for _, name := range []string{"first-profile", "second-profile"} {
		if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", admin, map[string]any{"name": name, "spec": map[string]any{"max_validity": "12m", "allowed_protocols": []string{"api"}}}); status != http.StatusCreated {
			t.Fatalf("create profile %s: %d %s", name, status, body)
		}
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/profiles", admin, map[string]any{"name": "other-names", "spec": map[string]any{"max_validity": "12m", "allowed_protocols": []string{"api"}, "allowed_dns_suffixes": []string{"other.test"}}}); status != http.StatusCreated {
		t.Fatalf("create profile other-names: %d %s", status, body)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/owners", admin, map[string]any{"kind": "team", "name": "Web"})
	var owner struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &owner) != nil {
		t.Fatalf("create owner: %d %s", status, body)
	}
	status, body = secretsReq(t, h, http.MethodPost, "/api/v1/identities", admin, map[string]any{"kind": "x509_certificate", "name": "claimed.example.test", "owner_id": owner.ID})
	var identity struct {
		ID string `json:"id"`
	}
	if status != http.StatusCreated || json.Unmarshal(body, &identity) != nil {
		t.Fatalf("create identity: %d %s", status, body)
	}
	path := "/api/v1/identities/" + identity.ID + "/profile"
	profileOf := func() string {
		t.Helper()
		stored, err := h.store.GetIdentity(ctx, h.tenant, identity.ID)
		if err != nil {
			t.Fatal(err)
		}
		name, err := h.srv.orch.IdentityProfileName(ctx, h.tenant, stored)
		if err != nil {
			t.Fatal(err)
		}
		return name
	}
	// Several rules exist and this identity names none. That stops its certificate, with the
	// command that helps, and never the page where a person chooses the rule.
	if status, body = secretsReq(t, h, http.MethodGet, "/api/v1/identities/"+identity.ID+"/application", admin, nil); status != http.StatusOK || strings.Contains(string(body), `"profile":{`) {
		t.Fatalf("the page of an identity without a rule: HTTP %d %s", status, body)
	}
	if status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/identities/"+identity.ID+"/transitions", seedScopedToken(t, h.store, h.tenant, "certs:issue", "identities:read", "identities:write"),
		"issue-without-a-rule", map[string]any{"to": "issued", "reason": "first certificate"}); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "identities profile "+identity.ID) {
		t.Fatalf("a first certificate without a rule: HTTP %d %s", status, body)
	}
	request := map[string]any{"profile_name": "first-profile", "reason": "short lifetimes for this site", "preview": true}
	status, body = secretsReqKey(t, h, http.MethodPost, path, admin, "profile-preview", request)
	if status != http.StatusOK || !strings.Contains(string(body), `"changed":true`) || !strings.Contains(string(body), `"effective_ttl_seconds":720`) || profileOf() != "" {
		t.Fatalf("preview: HTTP %d %s, profile %q; want the change described and nothing written", status, body, profileOf())
	}
	// A profile that would refuse the identity's name at the next renewal is refused now, in the preview.
	request["profile_name"] = "other-names"
	if status, body = secretsReqKey(t, h, http.MethodPost, path, admin, "profile-refused", request); status != http.StatusUnprocessableEntity || !strings.Contains(string(body), "DNS SAN") || profileOf() != "" {
		t.Fatalf("a profile that refuses the name: HTTP %d %s, profile %q; want 422 with the reason", status, body, profileOf())
	}
	request["profile_name"] = "first-profile"
	request["preview"] = false
	if status, body = secretsReqKey(t, h, http.MethodPost, path, admin, "profile-first", request); status != http.StatusOK || profileOf() != "first-profile" {
		t.Fatalf("first profile: HTTP %d %s, profile %q", status, body, profileOf())
	}
	request["profile_name"] = "second-profile"
	if status, body = secretsReqKey(t, h, http.MethodPost, path, admin, "profile-second", request); status != http.StatusOK || profileOf() != "second-profile" ||
		!strings.Contains(string(body), `"previous_profile_name":"first-profile"`) {
		t.Fatalf("change: HTTP %d %s, profile %q", status, body, profileOf())
	}
	request["profile_name"] = "not-a-profile"
	if status, _ = secretsReqKey(t, h, http.MethodPost, path, admin, "profile-unknown", request); status != http.StatusUnprocessableEntity || profileOf() != "second-profile" {
		t.Fatalf("unknown profile: HTTP %d, profile %q; want 422 and no change", status, profileOf())
	}
}
