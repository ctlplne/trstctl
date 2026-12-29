// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

type servedRenewalWait struct {
	IdentityID string     `json:"identity_id"`
	AgentName  string     `json:"agent_name"`
	Since      *time.Time `json:"since"`
	Detail     string     `json:"detail"`
}

// While the agent that has to install a renewal is away, the certificate and Home say which
// agent that is and since when. Once it reports again they say nothing.
func TestServedCertificatesNameTheAgentThatARenewalWaitsFor(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "web ops"})
	if err != nil {
		t.Fatal(err)
	}
	const agentID, targetID, receiptID = "66666666-6666-4666-8666-00000000c601", "66666666-6666-4666-8666-00000000c602", "66666666-6666-4666-8666-00000000c603"
	seen := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	agent := store.Agent{TenantID: h.tenant, ID: agentID, Name: "web3", Status: "active", Version: "1.0.0", LastSeenAt: &seen}
	if err := h.store.UpsertAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if err := h.store.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: h.tenant, Name: "web-3", Type: "nginx",
		Config: json.RawMessage(`{"required_agent_id":"` + agentID + `"}`), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "waiting.example.test", OwnerID: owner.ID,
		Attributes: json.RawMessage(`{"deployment_target_id":"` + targetID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	identity.Status = "renewing"
	if err := h.store.UpsertIdentity(ctx, identity); err != nil {
		t.Fatal(err)
	}
	cert := signedNotificationCertificate(t, h, owner.ID, identity.Name, time.Hour)
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: receiptID, TenantID: h.tenant, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "web-3", Fingerprint: cert.Fingerprint, Status: "verified", IdempotencyKey: receiptID,
			CreatedAt: time.Now(), UpdatedAt: time.Now()})
	}); err != nil {
		t.Fatal(err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "certs:read", "identities:read", "agents:read")
	withoutAgents := seedScopedToken(t, h.store, h.tenant, "certs:read", "identities:read")
	read := func(path string, into any) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodGet, path, tok, nil)
		if status != http.StatusOK || json.Unmarshal(body, into) != nil {
			t.Fatalf("GET %s: HTTP %d %s", path, status, body)
		}
	}
	waits := func() (*servedRenewalWait, *servedRenewalWait, []servedRenewalWait) {
		var one struct {
			Wait *servedRenewalWait `json:"renewal_waits"`
		}
		var list struct {
			Items []struct {
				ID   string             `json:"id"`
				Wait *servedRenewalWait `json:"renewal_waits"`
			} `json:"items"`
		}
		var home struct {
			Waiting []servedRenewalWait `json:"renewals_waiting"`
		}
		read("/api/v1/certificates/"+cert.ID, &one)
		read("/api/v1/certificates", &list)
		read("/api/v1/home/attention", &home)
		var listed *servedRenewalWait
		for _, item := range list.Items {
			if item.ID == cert.ID {
				listed = item.Wait
			}
		}
		return one.Wait, listed, home.Waiting
	}

	detail, listed, home := waits()
	for _, wait := range []*servedRenewalWait{detail, listed} {
		if wait == nil || wait.AgentName != "web3" || wait.IdentityID != identity.ID || wait.Since == nil {
			t.Fatalf("the certificate reads %+v, want the agent and since when", wait)
		}
	}
	if len(home) != 1 || home[0].AgentName != "web3" {
		t.Fatalf("Home lists %+v, want the site that waits", home)
	}
	// A reader who may not read agents learns that the renewal waits, not for which.
	all := tok
	tok = withoutAgents
	detail, listed, home = waits()
	for _, wait := range []*servedRenewalWait{detail, listed} {
		if wait == nil || wait.IdentityID != identity.ID || wait.AgentName != "" || wait.Since != nil || strings.Contains(wait.Detail, "web3") {
			t.Fatalf("without agents:read the certificate reads %+v", wait)
		}
	}
	if len(home) != 1 || home[0].AgentName != "" || strings.Contains(home[0].Detail, "web3") {
		t.Fatalf("without agents:read Home lists %+v", home)
	}
	tok = all

	now := time.Now().UTC()
	agent.LastSeenAt = &now
	if err := h.store.UpsertAgent(ctx, agent); err != nil {
		t.Fatal(err)
	}
	if detail, listed, home = waits(); detail != nil || listed != nil || len(home) != 0 {
		t.Fatalf("with the agent back the certificate still waits: %+v %+v %+v", detail, listed, home)
	}
}

// A certificate that trstctl installed for an identity, and that a scan found again on the
// host, has the identity's owner: it does not join the records that need one.
func TestServedFoundCertificateHasItsIdentitysOwner(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx, now := t.Context(), time.Now().UTC()
	owner, err := h.store.CreateOwner(ctx, store.Owner{TenantID: h.tenant, Kind: store.OwnerTeam, Name: "web ops"})
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.store.CreateIdentity(ctx, store.Identity{TenantID: h.tenant, Kind: store.KindX509Certificate, Name: "renewed.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	cert := signedNotificationCertificate(t, h, "", identity.Name, time.Hour)
	const receipt, sourceID, runID, findingID = "55555555-5555-4555-8555-00000000c701", "55555555-5555-4555-8555-00000000c702",
		"55555555-5555-4555-8555-00000000c703", "55555555-5555-4555-8555-00000000c704"
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		if err := h.store.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{ID: receipt, TenantID: h.tenant, IdentityID: &identity.ID,
			Destination: "connector.deploy", Connector: "nginx", Target: "web-1", Fingerprint: cert.Fingerprint, Status: "verified", IdempotencyKey: receipt,
			CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: sourceID, TenantID: h.tenant, Kind: "filesystem", Name: "host files", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := h.store.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: runID, TenantID: h.tenant, SourceID: sourceID, Status: "queued", RequestedBy: "test", CreatedAt: now}); err != nil {
			return err
		}
		return h.store.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{ID: findingID, TenantID: h.tenant, RunID: runID, SourceID: sourceID,
			Kind: "x509_certificate", Ref: "/etc/nginx/site.pem", Provenance: "filesystem", Fingerprint: cert.Fingerprint, Metadata: []byte(`{}`), DiscoveredAt: now})
	}); err != nil {
		t.Fatal(err)
	}
	tok := seedScopedToken(t, h.store, h.tenant, "nhi:read")
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/ownership/attribution", tok, nil)
	var attribution struct {
		Items []struct {
			Kind        string `json:"kind"`
			Fingerprint string `json:"fingerprint"`
			Status      string `json:"attribution_status"`
		} `json:"items"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &attribution) != nil {
		t.Fatalf("attribution: HTTP %d %s", status, body)
	}
	found := 0
	for _, item := range attribution.Items {
		if item.Fingerprint != cert.Fingerprint {
			continue
		}
		found++
		if item.Status != "attributed" {
			t.Fatalf("the renewed certificate reads %q, want its identity's owner: %s", item.Status, body)
		}
	}
	if found == 0 {
		t.Fatalf("the certificate is not in the inventory: %s", body)
	}
}
