// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// ReadDue enumerates the tenant registry. A forest row alone would never
// exercise the worker.
func scheduledWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	orch := orchestrator.NewOrchestrator(w.log, w.st, nil)
	if err := orch.RegisterTenant(w.ctx, w.tenant, "forest test", "register-forest-test"); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) replayForests() {
	w.t.Helper()
	p := NewProjection(w.st)
	if err := p.Reset(w.ctx); err != nil {
		w.t.Fatal(err)
	}
	if err := w.log.Replay(w.ctx, 0, func(e events.Event) error { return p.Apply(w.ctx, e) }); err != nil {
		w.t.Fatal(err)
	}
	w.s = w.service()
}

func (w *world) schedule(f Forest, enabled bool) Forest {
	w.t.Helper()
	got, err := w.s.SetSchedule(as(w.ctx, "operator"), w.tenant, f.ID, uuid.NewString(), enabled)
	if err != nil || got.ScheduleEnabled != enabled {
		w.t.Fatalf("set schedule %v: %+v %v", enabled, got, err)
	}
	return got
}

func (w *world) expectReads(n int) {
	w.t.Helper()
	if err := w.s.ReadDue(w.ctx); err != nil || len(w.q.entries) != n {
		w.t.Fatalf("got %d reads, want %d: %v", len(w.q.entries), n, err)
	}
}

func TestOnlyAnExplicitScheduleCanRepeatARead(t *testing.T) {
	w := scheduledWorld(t)
	a := w.forest("alpha", "a.example", configA)
	b := w.forest("beta", "b.example", configB)
	if a.ScheduleEnabled {
		t.Fatal("a new forest scheduled itself")
	}
	view, err := w.s.view(w.ctx, w.tenant, a, false, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(view)
	var fields map[string]any
	if err != nil || json.Unmarshal(raw, &fields) != nil || fields["schedule_enabled"] != false {
		t.Fatalf("schedule status missing: %s %v", raw, err)
	}
	if _, err := w.s.SetSchedule(as(w.ctx, "operator"), uuid.NewString(), a.ID, uuid.NewString(), true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("could set another tenant's schedule: %v", err)
	}
	w.expectReads(0)
	w.read(a.ID, report(configA, "1a", w.clock.Add(24*time.Hour)))
	w.clock = w.clock.Add(readEvery + time.Minute)
	w.replayForests()
	w.expectReads(1)
	w.schedule(b, true)
	w.replayForests()
	w.expectReads(2)
	w.expectReads(2)
	var job relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[1].Payload, &job); err != nil || job.ForestID != b.ID {
		t.Fatalf("scheduled the wrong forest: %+v %v", job, err)
	}
	w.schedule(b, false)
	w.replayForests()
	w.clock = w.clock.Add(readEvery + time.Minute)
	w.expectReads(2)
	w.read(b.ID, report(configB, "1b", w.clock.Add(24*time.Hour)))
	w.clock = w.clock.Add(readEvery + time.Minute)
	w.expectReads(3)
}

// A historical queue event remains useful for replaying signed pages. Even
// the most recent unfinished read must not grant a live relay new work.
func TestLegacyReadHistoryIsNotPermissionToContinue(t *testing.T) {
	w := scheduledWorld(t)
	a := w.forest("alpha", "a.example", configA)
	legacy := func() string {
		id := uuid.NewString()
		if err := record(w.ctx, w.st, w.log, w.tenant, id, EventReadQueued, ReadQueued{ForestID: a.ID, ReadID: id}, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}
	r := report(configA, "23", w.clock.Add(24*time.Hour))
	r.ReadID = legacy()
	if err := record(w.ctx, w.st, w.log, w.tenant, r.ReadID+":0", EventReadPage, ReadPage{ForestID: a.ID, Report: r}, nil); err != nil {
		t.Fatal(err)
	}
	pending := legacy()
	job := relay.ADCSForestReadIntent{ForestID: a.ID, SourceID: a.SourceID, RequiredAgentID: a.RelayID, CAConfigs: a.CAConfigs, ReadID: pending}
	for range 2 {
		f, err := w.s.Forest(w.ctx, w.tenant, a.ID)
		if err != nil || f.ReadID != "" || f.ScheduleEnabled || f.OKAt == nil {
			t.Fatalf("legacy forest: %+v %v", f, err)
		}
		if err := w.s.RecordPage(w.ctx, w.tenant, job, relay.ADCSForestReport{ReadID: pending, AfterID: 3}); err != nil {
			t.Fatal(err)
		}
		if err := w.s.RecordPage(w.ctx, w.tenant, job, relay.ADCSForestReport{ReadID: pending, Done: true}); err != nil {
			t.Fatal(err)
		}
		ledger, err := w.s.ledger(w.ctx, w.tenant, a.ID, "")
		if err != nil || len(ledger) != 1 || ledger[0].Serial != "23" {
			t.Fatalf("legacy ledger: %+v %v", ledger, err)
		}
		w.clock = w.clock.Add(readEvery + time.Minute)
		w.expectReads(0)
		w.replayForests()
	}
	w.read(a.ID, report(configA, "99", w.clock.Add(24*time.Hour)))
}

func (w *world) claim(f Forest, want int) []store.AgentJob {
	w.t.Helper()
	jobs, err := w.st.ClaimAgentJobs(w.ctx, w.tenant, f.RelayID, []string{relay.KindADCSForestRead}, []string{mtls.AgentRoleNetwork}, 10, time.Minute, w.clock)
	if err != nil || len(jobs) != want {
		w.t.Fatalf("got %d claims, want %d: %v", len(jobs), want, err)
	}
	return jobs
}

func (w *world) checkLease(f Forest, job store.AgentJob, want bool) {
	w.t.Helper()
	if _, ok, err := w.st.GetAgentJobForRedemption(w.ctx, w.tenant, f.RelayID, job.ID, w.clock); err != nil || ok != want {
		w.t.Fatalf("credential precheck %v, want %v: %v", ok, want, err)
	}
	if _, ok, err := w.st.AgentJobClaimForResult(w.ctx, w.tenant, f.RelayID, job.ID, job.ClaimAttempts, w.clock); err != nil || ok != want {
		w.t.Fatalf("result permission %v, want %v: %v", ok, want, err)
	}
	if ok, err := w.st.ExtendAgentJobClaim(w.ctx, w.tenant, f.RelayID, job.ID, job.ClaimAttempts, w.clock, w.clock.Add(2*time.Minute)); err != nil || ok != want {
		w.t.Fatalf("extension %v, want %v: %v", ok, want, err)
	}
}

func TestDisablingScheduleRecallsTheLeaseAndBlocksLatePages(t *testing.T) {
	w := scheduledWorld(t)
	w.s.Outbox = orchestrator.NewOutbox(w.st)
	a := w.forest("alpha", "a.example", configA)
	b := w.forest("beta", "b.example", configB)
	w.schedule(a, true)
	if err := w.s.ReadDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, b.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	w.clock = w.clock.Add(time.Minute)
	j := w.claim(a, 1)[0]
	w.checkLease(a, j, true)
	w.schedule(a, false)
	w.checkLease(a, j, false)
	w.checkCredential(a, j, false)
	var job relay.ADCSForestReadIntent
	if err := json.Unmarshal(j.Payload, &job); err != nil {
		t.Fatal(err)
	}
	w.schedule(a, true)
	if err := w.s.RecordPage(w.ctx, w.tenant, job, relay.ADCSForestReport{ReadID: job.ReadID, AfterID: 3}); err != nil {
		t.Fatal(err)
	}
	w.clock = w.clock.Add(3 * time.Minute)
	w.claim(a, 0)
	one := w.claim(b, 1)[0]
	w.schedule(b, false)
	w.checkLease(b, one, true)
	w.checkCredential(b, one, true)
	if _, err := w.s.RemoveForest(w.ctx, w.tenant, b.ID); err != nil {
		t.Fatal(err)
	}
	w.checkLease(b, one, false)
}

// Restore can put old jobs back AFTER migration 950002. Even a lease a
// previous binary handed out cannot be extended, used or answered.
func TestRestoredLegacyJobCannotBeClaimedOrRedeemed(t *testing.T) {
	w := scheduledWorld(t)
	a := w.forest("alpha", "a.example", configA)
	source, err := w.s.sourceIntent(w.ctx, w.tenant, a.SourceID)
	if err != nil {
		t.Fatal(err)
	}
	read := uuid.NewString()
	payload, err := json.Marshal(relay.ADCSForestReadIntent{ReadID: read, ForestID: a.ID, SourceID: a.SourceID, CAConfigs: a.CAConfigs, RequiredAgentID: a.RelayID, URL: source.URL, ConfigurationDN: source.ConfigurationDN, BindDN: source.BindDN, PasswordRef: source.PasswordRef})
	if err != nil {
		t.Fatal(err)
	}
	old := orchestrator.Entry{TenantID: w.tenant, Destination: relay.KindADCSForestRead, IdempotencyKey: "adcs-forest-read:" + read + ":0", Payload: payload, RequiredAgentRole: mtls.AgentRoleNetwork, RequiredAgentID: a.RelayID}
	out := orchestrator.NewOutbox(w.st)
	if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		_, err := out.EnqueueIfAbsent(w.ctx, tx, old)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w.clock = w.clock.Add(time.Minute)
	w.claim(a, 0)
	var j store.AgentJob
	if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(w.ctx, `UPDATE outbox SET claimed_by_agent_id=$3, claim_attempts=1, claim_expires_at=$4 WHERE tenant_id=$1 AND idempotency_key=$2 RETURNING id,claim_attempts`, w.tenant, old.IdempotencyKey, a.RelayID, w.clock.Add(time.Minute)).Scan(&j.ID, &j.ClaimAttempts)
	}); err != nil {
		t.Fatal(err)
	}
	w.checkLease(a, j, false)
	j.Payload, j.IdempotencyKey = old.Payload, old.IdempotencyKey
	w.checkCredential(a, j, false)
}

// The precheck may have run before a stop. The atomic, single-use handoff
// must independently reject a recalled lease or restored legacy snapshot.
func (w *world) checkCredential(f Forest, j store.AgentJob, want bool) {
	w.t.Helper()
	peer := store.AgentPeerAuthorization{Serial: uuid.NewString(), Fingerprint: uuid.NewString(), Roles: []string{mtls.AgentRoleNetwork}}
	w.exec(`INSERT INTO agent_certificate_bindings (tenant_id, agent_id, serial, fingerprint, not_after, event_seq)
            VALUES ($1,$2,$3,$4,$5,1)`, w.tenant, f.RelayID, peer.Serial, peer.Fingerprint, w.clock.Add(time.Hour))
	snapshot := store.AgentJobForRedemption{ID: j.ID, ClaimAttempts: j.ClaimAttempts, RequiredAgentID: f.RelayID, RequiredAgentRole: mtls.AgentRoleNetwork, Destination: relay.KindADCSForestRead, Payload: j.Payload, IdempotencyKey: j.IdempotencyKey}
	if _, ok, err := w.st.RedeemAgentJobCredential(w.ctx, w.tenant, f.RelayID, j.ID, j.ClaimAttempts, snapshot, []byte("test binding"), w.clock, peer); err != nil || ok != want {
		w.t.Fatalf("credential permission %v, want %v: %v", ok, want, err)
	}
}

func TestScheduleHandlerRequiresDiscoveryWriteAndAnExplicitDecision(t *testing.T) {
	w := scheduledWorld(t)
	f := w.forest("alpha", "a.example", configA)
	ctx := t.Context()
	orch := orchestrator.NewOrchestrator(w.log, w.st, nil)
	other := uuid.NewString()
	if err := orch.RegisterTenant(ctx, other, "Another tenant", "register-other"); err != nil {
		t.Fatal(err)
	}
	srv, err := server.Build(ctx, server.Deps{Store: w.st, Log: w.log, APIOptions: []api.Option{api.WithADCSForests(w.s)}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(stop); err != nil {
			t.Error(err)
		}
	})
	local := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(local.Close)
	token := func(tenant, name, scope string) []byte {
		t.Helper()
		until := time.Now().UTC().Add(time.Hour)
		_, material, err := orch.CreateAPIToken(as(ctx, name), tenant, name, []string{scope}, &until)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { secret.Wipe(material) })
		return material
	}
	observer := token(w.tenant, "observer", "discovery:read")
	operator := token(w.tenant, "operator", "discovery:write")
	outsider := token(other, "outsider", "*")
	post := func(caller []byte, op, key, body string, want int) bool {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, local.URL+"/api/v1/adcs-forests/forests/"+f.ID+"/"+op, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+secrettext.String(caller))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		resp, err := local.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != want {
			t.Fatalf("%s returned %d, want %d", key, resp.StatusCode, want)
		}
		if want >= 400 {
			return false
		}
		var view struct {
			Enabled *bool `json:"schedule_enabled"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&view); err != nil || view.Enabled == nil {
			t.Fatalf("missing schedule_enabled: %v", err)
		}
		return *view.Enabled
	}
	const yes = `{"enabled":true}`
	post(observer, "schedule", "reader", yes, 403)
	post(outsider, "schedule", "wrong-tenant", yes, 404)
	for _, body := range []string{"{}", `{"enabled":null}`, `{"enabled":"yes"}`, `{"enabled":true,"extra":true}`} {
		post(operator, "schedule", uuid.NewString(), body, 400)
	}
	w.expectReads(0)
	if post(operator, "read", "manual", "", 202) {
		t.Fatal("one-off read started a schedule")
	}
	if !post(operator, "schedule", "on", yes, 200) {
		t.Fatal("explicit start was ignored")
	}
	// The body is part of the command, even if the actor and path did not change.
	post(operator, "schedule", "on", `{"enabled":false}`, http.StatusConflict)
	post(operator, "schedule", "on", "", http.StatusBadRequest)
	post(operator, "schedule", "on", `{ "enabled": true }`, http.StatusConflict)

	if still, err := w.s.Forest(ctx, w.tenant, f.ID); err != nil || !still.ScheduleEnabled {
		t.Fatal("a conflicting retry changed the forest schedule")
	}
	if post(operator, "schedule", "off", `{"enabled":false}`, 200) {
		t.Fatal("stop was ignored")
	}
	// A stale command retry returns its original answer without starting over.
	if !post(operator, "schedule", "on", yes, 200) {
		t.Fatal("lost idempotent answer")
	}
	w.clock = w.clock.Add(readEvery + time.Minute)
	w.expectReads(1)
	current, err := w.s.Forest(ctx, w.tenant, f.ID)
	if err != nil || current.ScheduleEnabled || current.ReadID == "" {
		t.Fatalf("stop must preserve a manual read: %+v %v", current, err)
	}
}

func TestManualReadPagesAreAuthorizedExactlyOnce(t *testing.T) {
	w := scheduledWorld(t)
	a := w.forest("alpha", "a.example", configA)
	if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, a.ID, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	var job relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[0].Payload, &job); err != nil {
		t.Fatal(err)
	}
	partial := relay.ADCSForestReport{ReadID: job.ReadID, AfterID: 3, Rejected: 1}
	for _, change := range []func(*relay.ADCSForestReadIntent){
		func(j *relay.ADCSForestReadIntent) { j.RequiredAgentID = uuid.NewString() },
		func(j *relay.ADCSForestReadIntent) { j.SourceID = uuid.NewString() },
		func(j *relay.ADCSForestReadIntent) { j.CAConfigs = []string{configB} },
	} {
		wrong := job
		change(&wrong)
		if err := w.s.RecordPage(w.ctx, w.tenant, wrong, partial); err != nil {
			t.Fatal(err)
		}
	}
	w.expectReads(1)
	for range 2 {
		if err := w.s.RecordPage(w.ctx, w.tenant, job, partial); err != nil {
			t.Fatal(err)
		}
	}
	w.expectReads(2)
	w.replayForests()
	var next relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[1].Payload, &next); err != nil || next.Page != 1 || next.AfterRequestID != 3 {
		t.Fatalf("next page: %+v %v", next, err)
	}
	if err := w.s.RecordPage(w.ctx, w.tenant, next, relay.ADCSForestReport{ReadID: next.ReadID, Page: 1, Done: true}); err != nil {
		t.Fatal(err)
	}
	current, err := w.s.Forest(w.ctx, w.tenant, a.ID)
	if err != nil || current.ReadID != "" || current.OKAt != nil || current.LastError == "" || current.Rejected != 1 || current.ScheduleEnabled {
		t.Fatalf("manual read: %+v %v", current, err)
	}
}

func TestPopulatedForestUpgradeRecallsOnlyOutstandingLegacyJobs(t *testing.T) {
	// Open an isolated pre-upgrade database with the original file and
	// checksum. Restore the package fixture immediately after it is open.
	old := func() *store.Store {
		t.Helper()
		const path = "migrations/950001_adcs_forests.sql"
		raw, err := fs.ReadFile(MigrationsFS(), path)
		if err != nil {
			t.Fatal(err)
		}
		all := databases.ExtraMigrations
		defer func() { databases.ExtraMigrations = all }()
		databases.ExtraMigrations = []fs.FS{fstest.MapFS{path: &fstest.MapFile{Data: raw}}}
		return databases.Open(t)
	}()
	ctx := t.Context()
	w := &world{t: t, ctx: ctx, tenant: uuid.NewString(), st: old}
	id, agent, held, complete := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	w.exec(`INSERT INTO adcs_forests (tenant_id,forest_id,name,dns_name,source_id,relay_agent_id,ca_configs,created_at,event_sequence,read_id,ok_at)
        VALUES ($1,$2,'alpha','a.example',$3,$4,$5,now(),1,$6,now())`, w.tenant, id, uuid.NewString(), agent, []string{configA}, held)
	w.exec(`INSERT INTO adcs_forest_certs (tenant_id,forest_id,ca_config,request_id,serial,template,requester,common_name,not_after,read_id)
        VALUES($1,$2,$3,1,'1a','','reader','web01',now()+interval '1 day',$4)`, w.tenant, id, configA, held)
	w.exec(`INSERT INTO adcs_forests (tenant_id,forest_id,name,dns_name,source_id,relay_agent_id,ca_configs,created_at,event_sequence,ok_at)
        VALUES ($1,$2,'beta','b.example',$3,$4,$5,now(),1,now())`, w.tenant, complete, uuid.NewString(), uuid.NewString(), []string{configB})
	w.exec(`INSERT INTO outbox (tenant_id,destination,idempotency_key,payload,status,claimed_by_agent_id,claim_expires_at)
        VALUES ($1,'adcs.forest_read','adcs-forest-read:first:0','{}','pending',NULL,NULL),
               ($1,'adcs.forest_read','adcs-forest-read:second:0','{}','pending',$2,now()+interval '1 minute'),
               ($1,'adcs.forest_read','adcs-forest-read:done:0','{}','delivered',NULL,NULL),
               ($1,'adcs.inventory','inventory-job','{}','pending',NULL,NULL)`, w.tenant, agent)
	old.WithExtraMigrations(MigrationsFS())
	if err := old.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	f, err := (&Service{Store: old}).Forest(ctx, w.tenant, id)
	if err != nil || f.ScheduleEnabled || f.ReadID != "" || f.OKAt == nil || f.LastError == "" {
		t.Fatalf("migrated forest: %+v %v", f, err)
	}
	rows, err := (&Service{Store: old}).ledger(ctx, w.tenant, id, configA)
	if err != nil || len(rows) != 1 || rows[0].Serial != "1a" {
		t.Fatalf("lost pre-upgrade evidence: %+v %v", rows, err)
	}
	clean, err := (&Service{Store: old}).Forest(ctx, w.tenant, complete)
	if err != nil || clean.LastError != "" || clean.OKAt == nil || clean.ScheduleEnabled {
		t.Fatalf("a complete legacy inventory was disturbed: %+v %v", clean, err)
	}
	var stopped, delivered, other int
	err = old.WithTenant(ctx, w.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
            count(*) FILTER (WHERE destination='adcs.forest_read' AND status='cancelled' AND agent_recalled_at IS NOT NULL),
            count(*) FILTER (WHERE destination='adcs.forest_read' AND status='delivered' AND agent_recalled_at IS NULL),
            count(*) FILTER (WHERE destination='adcs.inventory' AND status='pending' AND agent_recalled_at IS NULL)
            FROM outbox WHERE tenant_id=$1`, w.tenant).Scan(&stopped, &delivered, &other)
	})
	if err != nil || stopped != 2 || delivered != 1 || other != 1 {
		t.Fatalf("stopped=%d complete=%d other=%d: %v", stopped, delivered, other, err)
	}
}

// Restoring an outbox snapshot must not override the more recent stop in
// the rebuilt event projection, even for jobs minted by this version.
func TestRestoredLeaseMustStillMatchTheCurrentRead(t *testing.T) {
	w := scheduledWorld(t)
	w.s.Outbox = orchestrator.NewOutbox(w.st)
	a := w.forest("alpha", "a.example", configA)
	w.schedule(a, true)
	if err := w.s.ReadDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	w.clock = w.clock.Add(time.Minute)
	j := w.claim(a, 1)[0]
	w.schedule(a, false)
	w.schedule(a, true)
	w.exec(`UPDATE outbox SET status='pending',agent_recalled_at=NULL,claimed_by_agent_id=$3,claim_expires_at=$4
            WHERE tenant_id=$1 AND id=$2`, w.tenant, j.ID, a.RelayID, j.ClaimExpiresAt)
	w.checkLease(a, j, false)
	w.checkCredential(a, j, false)
	w.clock = w.clock.Add(2 * time.Minute)
	w.claim(a, 0)
}
