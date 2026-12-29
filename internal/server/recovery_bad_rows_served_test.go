// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type lockedLog struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

func revocationCommand(t *testing.T, tenantID, tokenID string) store.APITokenRevocationCommand {
	t.Helper()
	data, err := json.Marshal(projections.APITokenRevoked{ID: tokenID, RevokedBy: "operator", Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return store.APITokenRevocationCommand{TenantID: tenantID, TokenID: tokenID, Event: events.Event{
		ID: uuid.NewString(), Type: projections.EventAPITokenRevoked, TenantID: tenantID,
		SchemaVersion: events.DefaultSchemaVersion, Time: time.Now().UTC().Truncate(time.Microsecond), Data: data,
	}}
}

// One stored command that contradicts its own record holds what it protects and
// nothing else: the control plane starts, the other commands are finished, and
// every sweep goes on.
func TestOneContradictingCommandHoldsOnlyItself(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "bad rows tenant")
	ctx := context.Background()
	const storedValue = "value-that-no-log-may-show"
	drifted := strings.Repeat("0", 64)
	// Each row is pending, and its digest or its content is not what was recorded.
	bad := map[string]string{ // #nosec G101 -- SQL statements with made-up values, no credential (CWE-798)
		"agent_removals": `INSERT INTO agent_removal_commands (tenant_id,agent_id,kind,event_id,event_time,event_payload,payload_sha256)
			VALUES ($1,gen_random_uuid(),'offboard',gen_random_uuid(),now(),$2,$3)`,
		"api_token_revocations": `INSERT INTO api_token_revocation_commands (tenant_id,token_id,event_id,event_time,event_payload,payload_sha256)
			VALUES ($1,gen_random_uuid(),gen_random_uuid(),now(),$2,$3)`,
		"machine_sign_in_methods": `INSERT INTO machine_auth_method_commands (tenant_id,method_name,target_disabled,event_id,event_time,event_payload,payload_sha256)
			VALUES ($1,'drifted-method',true,gen_random_uuid(),now(),$2,$3)`,
		"member_removals": `INSERT INTO tenant_member_offboard_commands (tenant_id,subject_ref,event_id,event_time,event_schema_version,event_payload,payload_sha256)
			VALUES ($1,repeat('a',64),gen_random_uuid(),now(),1,$2,$3)`,
		"member_changes": `INSERT INTO tenant_member_upsert_commands (tenant_id,subject_ref,event_id,event_time,event_schema_version,event_payload,payload_sha256)
			VALUES ($1,repeat('b',64),gen_random_uuid(),now(),1,$2,$3)`,
		"ca_dependent_releases": `INSERT INTO ca_ceremony_effect_commands (tenant_id,ceremony_id,key_id,certificate_id,operation,event_id,event_time,event_actor,actor_sha256,event_payload,payload_sha256)
			VALUES ($1,gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'release_managed_ca_leaf',gen_random_uuid()::text,now(),$2,$3,$2,$3)`,
		"ca_ceremony_cancellations": `INSERT INTO ca_ceremony_cancel_commands (tenant_id,ceremony_id,event_id,event_time,event_payload,payload_sha256)
			VALUES ($1,gen_random_uuid(),gen_random_uuid()::text,now(),$2,$3)`,
		"attester_trust": `INSERT INTO workload_attester_trust_commands (tenant_id,source_id,event_id,event_type,event_time,event_payload,payload_sha256,binding_sha256,request_binding,target_disabled)
			VALUES ($1,gen_random_uuid(),gen_random_uuid(),'workload.attester_trust_source.revoked',now(),$2,$3,$3,$3,true)`,
		"identity_ends": `INSERT INTO identity_terminal_commands (tenant_id,identity_id,event_id,event_type,event_time,event_schema_version,event_payload,payload_sha256,request_binding,target_state)
			VALUES ($1,gen_random_uuid(),gen_random_uuid(),'identity.revoked',now(),1,$2,$3,$3,'revoked')`,
		"certificate_revocations": `INSERT INTO certificate_revocation_authority_commands (tenant_id,event_id,event_type,event_time,event_schema_version,event_payload,payload_sha256,request_binding)
			VALUES ($1,gen_random_uuid()::text,'certificate.revoked',now(),1,$2,$3,$3)`,
		"approved_commands": `INSERT INTO approved_target_event_fences (tenant_id,target_kind,command_key,request_binding,approval_request_id,approval_intent_digest,event_id,event_type,schema_version,event_time,event_payload,payload_sha256,semantic_sha256,approval)
			VALUES ($1,'code_signing_command','drifted-command',$3,gen_random_uuid(),'sha256:'||repeat('0',64),gen_random_uuid(),'codesign.commanded',2,now(),$2,$3,$3,'{}')`,
		"application_secrets": `INSERT INTO application_secret_import_batches (tenant_id,event_id,tenant_epoch,request_binding,payload_sha256,command_payload,actor,actor_subject_ref,event_time)
			VALUES ($1,gen_random_uuid(),gen_random_uuid(),$3,$3,$2,'{}','subject',now())`,
		"cloud_machine_changes": `INSERT INTO cloud_machine_changes (tenant_id,id,intent,state,approval_request_id,intent_digest,requested_by,created_at,updated_at,expires_at,event_sequence)
			VALUES ($1,gen_random_uuid(),to_jsonb(convert_from($2,'UTF8')),'queued',gen_random_uuid(),$3,'operator',now(),now(),now(),1)`,
	}
	insert := func(statement string) {
		t.Helper()
		args := []any{h.tenant, []byte(storedValue), drifted}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, statement, args...)
			return err
		}); err != nil {
			t.Fatalf("plant %s: %v", statement, err)
		}
	}
	for _, statement := range bad {
		insert(statement)
	}
	// Commands behind the bad ones, in the same tenant.
	token := func() string {
		t.Helper()
		record, err := h.store.CreateAPIToken(ctx, store.APITokenRecord{
			TenantID: h.tenant, TokenHash: uuid.NewString(), Subject: "revoked", MintedBy: "revoked", Scopes: []string{"certs:read"},
		})
		if err != nil {
			t.Fatal(err)
		}
		return record.ID
	}
	good := revocationCommand(t, h.tenant, token())
	if _, _, err := h.store.ClaimAPITokenRevocationCommand(ctx, good); err != nil {
		t.Fatal(err)
	}

	secretKEK, err := kek.LoadOrCreate(secretsTestKEKPath(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secretKEK.Destroy)
	logged := &lockedLog{}
	restarted, err := Build(ctx, Deps{Store: h.store, Log: h.log, Signer: h.signer, SignAuthorizer: h.authz,
		CACertFile: h.caFile, KEK: secretKEK, EnableSecretsAPI: true,
		Logger: slog.New(slog.NewTextHandler(logged, nil))})
	if err != nil {
		t.Fatalf("one bad command per step stopped the start: %v", err)
	}
	cleanupServedServer(t, restarted)
	pending, err := h.store.ListPendingAPITokenRevocations(ctx, h.tenant, 10, commandsOf(restarted, "api_token_revocations", h.tenant)...)
	if err != nil || len(pending) != 0 {
		t.Fatalf("the command behind the bad one was not finished at the start: %d %v", len(pending), err)
	}

	later := revocationCommand(t, h.tenant, token())
	if _, _, err := h.store.ClaimAPITokenRevocationCommand(ctx, later); err != nil {
		t.Fatal(err)
	}
	// A command whose stored copy differs from what the event log holds is found
	// only while it is finished, not while it is read.
	differs := revocationCommand(t, h.tenant, token())
	if _, _, err := h.store.ClaimAPITokenRevocationCommand(ctx, differs); err != nil {
		t.Fatal(err)
	}
	other := differs.Event
	other.Data = revocationCommand(t, h.tenant, uuid.NewString()).Event.Data
	if _, err := h.log.Append(ctx, other); err != nil {
		t.Fatal(err)
	}
	restarted.reconcileApplicationSecretMutationsOnce(ctx)
	restarted.reconcileApplicationSecretMutationsOnce(ctx)

	for step := range bad {
		want := 1
		if step == "api_token_revocations" {
			want = 2
		}
		got := len(restarted.recovery.steps[step])
		if step == "application_secrets" {
			got = restarted.api.ApplicationSecretMutationReconcileBlockedCount()
		}
		if got != want {
			t.Errorf("%s: %d commands wait, want %d", step, got, want)
		}
	}
	var left int
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM api_token_revocation_commands
		WHERE tenant_id=$1 AND status='pending' AND event_id=$2`, h.tenant, later.Event.ID).Scan(&left); err != nil || left != 0 {
		t.Fatalf("the sweep did not finish the command behind the bad ones: %d %v", left, err)
	}
	// The command that differs stays, so its token stays denied.
	if err := h.store.SystemPool().QueryRow(ctx, `SELECT count(*) FROM api_token_revocation_commands
		WHERE tenant_id=$1 AND status='pending' AND event_id=$2`, h.tenant, differs.Event.ID).Scan(&left); err != nil || left != 1 {
		t.Fatalf("a contradicting command was released: %d %v", left, err)
	}
	var waiting *store.WaitingCommandsError
	if _, err := restarted.orch.ReconcilePendingAPITokenRevocations(ctx); !errors.As(err, &waiting) || len(waiting.Commands) != 2 {
		t.Fatalf("revocation step = %v, want two waiting commands", err)
	}
	text := logged.String()
	if strings.Contains(text, storedValue) {
		t.Error("the log shows a stored value")
	}
	for _, step := range []string{"agent_removals", "identity_ends", "cloud_machine_changes"} {
		if n := strings.Count(text, "step="+step+" "); n != 1 {
			t.Errorf("%s: the bad command is named %d times, want once", step, n)
		}
	}
}

func commandsOf(s *Server, step, tenantID string) []string {
	var out []string
	for key := range s.recovery.steps[step] {
		if command, ok := strings.CutPrefix(key, tenantID+"/"); ok {
			out = append(out, command)
		}
	}
	return out
}

// The expiry sweep reads the tokens of every tenant. One that cannot be revoked
// must not keep the tokens behind it alive.
func TestOneUnrevocableTokenDoesNotKeepOthersFromExpiring(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	registerServedTenant(t, h, "first expiry tenant")
	const secondTenant = "22222222-2222-2222-2222-222222222222"
	registerServedTenantID(t, h, secondTenant, "second expiry tenant")
	ctx := context.Background()
	expiredToken := func(tenantID string, age time.Duration) store.APITokenRecord {
		t.Helper()
		expires := time.Now().UTC().Add(-age)
		record, err := h.store.CreateAPIToken(ctx, store.APITokenRecord{
			TenantID: tenantID, TokenHash: uuid.NewString(), Subject: "expiring", MintedBy: "expiring", Scopes: []string{"certs:read"}, ExpiresAt: &expires,
		})
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	stuck := expiredToken(h.tenant, 2*time.Hour)
	behind := expiredToken(secondTenant, time.Hour)
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO api_token_revocation_commands (tenant_id,token_id,event_id,event_time,event_payload,payload_sha256)
			VALUES ($1,$2,gen_random_uuid(),now(),'{}',repeat('0',64))`, h.tenant, stuck.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	expired, err := h.srv.orch.ExpireAPITokens(ctx, time.Now().UTC(), 10)
	if expired != 1 || !errors.Is(err, store.ErrStoredCommandContradiction) {
		t.Fatalf("expiry sweep = %d, %v; want the other token expired and the stuck one reported", expired, err)
	}
	if after, err := h.store.GetAPIToken(ctx, secondTenant, behind.ID); err != nil || after.RevokedAt == nil {
		t.Fatalf("the token behind the stuck one was not revoked: %+v %v", after, err)
	}
}
