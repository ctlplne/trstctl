// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	googleuuid "github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

func TestAgentCertificateSerialFenceMatchesRecordedCanonicalForm(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "serial fixture"}); err != nil {
		t.Fatal(err)
	}
	const (
		projectedAgent = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		commandAgent   = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_cert_revocations
			(tenant_id, agent_id, selector_type, selector, revoked_at)
			VALUES ($1,$2,'serial','000abc',$3)`, tenantA, projectedAgent, time.Now().UTC()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO agent_removal_commands
			(tenant_id, agent_id, kind, serial, event_id, event_time, status)
			VALUES ($1,$2,'cert','000def',$3,$4,'completed')`,
			tenantA, commandAgent, googleuuid.NewString(), time.Now().UTC())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		agent, serial string
		want          bool
	}{
		{projectedAgent, "abc", true},
		{projectedAgent, "0ABC", true},
		{commandAgent, "def", true},
		{commandAgent, "0x0DEF", true},
		{projectedAgent, "abd", false},
		{commandAgent, "abc", false},
	} {
		denied, err := s.AgentCertRevoked(ctx, tenantA, tc.agent, tc.serial, "")
		if err != nil || denied != tc.want {
			t.Errorf("agent=%s serial=%s denied=%t err=%v, want %t", tc.agent, tc.serial, denied, err, tc.want)
		}
	}
	if denied, err := s.AgentCertRevoked(ctx, tenantB, projectedAgent, "abc", ""); err != nil || denied {
		t.Errorf("neighbor tenant denied=%t err=%v, want false", denied, err)
	}
	command, created, err := s.ClaimAgentRemovalCommand(ctx, store.AgentRemovalCommand{
		TenantID: tenantA, AgentID: commandAgent, Kind: "cert", Serial: "def",
		Event: events.Event{
			ID: googleuuid.NewString(), TenantID: tenantA, Type: "agent.cert.revoked",
			SchemaVersion: events.DefaultSchemaVersion, Time: time.Now().UTC().Truncate(time.Microsecond),
			Data: []byte(`{"serial":"def"}`),
		},
	})
	if err != nil || created || command.Serial != "000def" || command.Status != "completed" {
		t.Fatalf("canonical retry command=%+v created=%t err=%v", command, created, err)
	}
}

func TestAgentCertificateSelectorMustMatchBinding(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "selector fixture"}); err != nil {
		t.Fatal(err)
	}
	const agentID = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	check := func(tenant, serial, fingerprint string, want bool) {
		t.Helper()
		known, err := s.AgentCertificateSelectorKnown(ctx, tenant, agentID, serial, fingerprint)
		if err != nil || known != want {
			t.Errorf("tenant=%s serial=%q fingerprint=%q known=%t err=%v, want %t",
				tenant, serial, fingerprint, known, err, want)
		}
	}
	check(tenantA, "abc", "", false)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return s.ApplyAgentCertificateBindingTx(ctx, tx, store.AgentCertificateBinding{
			TenantID: tenantA, AgentID: agentID, Serial: "abc", Fingerprint: "f00",
			NotAfter: time.Now().Add(time.Hour), EventSeq: 1,
		})
	}); err != nil {
		t.Fatal(err)
	}
	check(tenantA, "abc", "", true)
	check(tenantA, "0ABC", "", true)
	check(tenantA, "", "f00", true)
	check(tenantA, "abc", "f00", true)
	check(tenantA, "abd", "", false)
	check(tenantA, "", "f01", false)
	check(tenantA, "abc", "f01", false)
	check(tenantB, "abc", "f00", false)
}
