// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// An agent of an old release cannot clear the key of an interrupted renewal and
// reports the same refusal on every retry. The cause then says to replace the
// host's agent, and says it only while the agent still reports the old release.
func TestRenewalFailureOfAnOldAgentSaysToReplaceIt(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const (
		ownerID    = "22000000-0000-4000-8000-000000000801"
		agentID    = "22000000-0000-4000-8000-000000000802"
		identityID = "22000000-0000-4000-8000-000000000803"
	)
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "old agent"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertOwner(ctx, store.Owner{ID: ownerID, TenantID: tenantA, Kind: store.OwnerService, Name: "owner"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertIdentity(ctx, store.Identity{ID: identityID, TenantID: tenantA, OwnerID: ownerID,
		Name: "shop.example.test", Kind: store.KindX509Certificate, Status: "renewal_failed", Attributes: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	seen := time.Now().UTC()
	report := func(release string) {
		t.Helper()
		if err := s.UpsertAgent(ctx, store.Agent{ID: agentID, TenantID: tenantA, Name: "web-1", Status: "active",
			Version: release, Roles: []string{"host"}, LastSeenAt: &seen}); err != nil {
			t.Fatal(err)
		}
	}
	report("v0.7.5")
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		var job int64
		if err := tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,attempts,claim_attempts)
			VALUES($1,'endpoint.renew',$2,'old-agent-job','host',1,1) RETURNING id`,
			tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":"t-slot"}`, identityID))).Scan(&job); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO agent_job_attempt_bindings (tenant_id, job_id, attempt, agent_id, destination)
			VALUES ($1, $2, 1, $3, 'endpoint.renew')`, tenantA, job, agentID); err != nil {
			return err
		}
		id := identityID
		return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
			ID: "22000000-0000-4000-8000-000000000804", TenantID: tenantA, OutboxID: &job, IdentityID: &id,
			Destination: "connector.deploy", Connector: "nginx", Target: "slot-target", Status: "failed", Attempts: 1,
			Reason: store.AgentFailureReported, Detail: "attempt failed on enrolled agent web-1; delivery is not confirmed: " + transport.HostRenewSlotBusyDetail,
		})
	}); err != nil {
		t.Fatal(err)
	}
	failure, found, err := s.LatestHostRenewalFailure(ctx, tenantA, identityID)
	if err != nil || !found || failure.ReplaceAgent == nil || failure.ReplaceAgent.Name != "web-1" ||
		!strings.Contains(failure.Cause, `"web-1" runs release v0.7.5`) || !strings.Contains(failure.Cause, "#replace-the-host-agents") {
		t.Fatalf("an old agent: %+v %v %v", failure, found, err)
	}
	// Home lists the site with the end of the certificate that it serves.
	ends := seen.Add(48 * time.Hour).Truncate(time.Second)
	owner := ownerID
	if _, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &owner, Subject: "CN=shop.example.test",
		Fingerprint: "old-agent-served", NotBefore: &seen, NotAfter: &ends, Status: "active", Source: "issued"}); err != nil {
		t.Fatal(err)
	}
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		id := identityID
		return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
			ID: "22000000-0000-4000-8000-000000000805", TenantID: tenantA, IdentityID: &id, Destination: "connector.deploy",
			Connector: "nginx", Target: "slot-target", Status: "delivered", Attempts: 1, Fingerprint: "old-agent-served",
		})
	}); err != nil {
		t.Fatal(err)
	}
	sites, err := s.RenewalsNeedingNewAgent(ctx, tenantA)
	if err != nil || len(sites) != 1 || sites[0].IdentityID != identityID || sites[0].Agent.Release != "v0.7.5" || !sites[0].EndsAt.Equal(ends) {
		t.Fatalf("sites that need a new agent = %+v, %v", sites, err)
	}
	report("v0.7.6")
	failure, _, err = s.LatestHostRenewalFailure(ctx, tenantA, identityID)
	if err != nil || failure.ReplaceAgent != nil || failure.Cause != store.RenewalCauseHostSlotBusy {
		t.Fatalf("a replaced agent: %+v %v", failure, err)
	}
	if sites, err := s.RenewalsNeedingNewAgent(ctx, tenantA); err != nil || len(sites) != 0 {
		t.Fatalf("after the replacement = %+v, %v", sites, err)
	}
}

// An agent up to 0.7.5 trusts the agent CA certificate that it was enrolled with. Once the
// CA is renewed, the hosts with such an agent have until the end of the old one.
func TestOldAgentsLoseTheControlPlaneWithTheirCACertificate(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	const handle = "agent-ca"
	forget := func() {
		if _, err := s.SystemPool().Exec(context.Background(), `DELETE FROM own_ca_certificates WHERE signer_handle = $1`, handle); err != nil {
			t.Error(err)
		}
	}
	forget()
	t.Cleanup(forget)
	for _, tenant := range []string{tenantA, tenantB} {
		if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "old agents " + tenant[:8]}); err != nil {
			t.Fatal(err)
		}
	}
	enroll := func(tenant, last, name, release, status string) {
		t.Helper()
		if err := s.UpsertAgent(ctx, store.Agent{ID: "22000000-0000-4000-8000-00000000081" + last, TenantID: tenant, Name: name,
			Status: status, Version: release, Roles: []string{"host"}}); err != nil {
			t.Fatal(err)
		}
	}
	record := func(name string, end time.Time) {
		t.Helper()
		if err := s.RecordOwnCACertificate(ctx, store.OwnCACertificate{SignerHandle: handle, Fingerprint: crypto.SHA256Hex([]byte(name)), DER: []byte(name), NotAfter: end}); err != nil {
			t.Fatal(err)
		}
	}
	ends := time.Now().UTC().Truncate(time.Second).AddDate(0, 0, 60)
	enroll(tenantA, "1", "web-2", "v0.7.5", "active")
	enroll(tenantA, "2", "web-1", "0.7.4", "active")
	enroll(tenantA, "3", "current", "0.8.0", "active")
	enroll(tenantA, "4", "gone", "0.7.5", "offboarded")
	enroll(tenantB, "5", "elsewhere", "0.7.5", "active")
	record("first", ends)
	if old, err := s.OldAgentsCutOff(ctx, tenantA); err != nil || old.Count != 0 {
		t.Fatalf("before a renewal: %+v, %v", old, err)
	}
	record("renewed", ends.AddDate(10, 0, 0))
	// Whoever enrolls now gets the renewed certificate, whatever its release.
	enroll(tenantA, "6", "late", "0.7.5", "active")
	old, err := s.OldAgentsCutOff(ctx, tenantA)
	if err != nil || old.Count != 2 || !slices.Equal(old.Names, []string{"web-1", "web-2"}) || !old.At.Equal(ends) {
		t.Fatalf("after the renewal: %+v, %v; want web-1 and web-2 until %s", old, err, ends)
	}
}
