// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// fakeMoves stands for the free moves between authorities.
type fakeMoves struct {
	tenant string
	sites  map[string][]api.MoveSite // by issuer name
	moves  map[string]*api.MoveStatus
	starts []api.MoveRequest
	// refuseIssuer fails the start of a move to this issuer.
	refuseIssuer string
	subject      string
}

func (f *fakeMoves) MoveSitesOfIssuer(_ context.Context, _, issuer string) ([]api.MoveSite, error) {
	return f.sites[issuer], nil
}

func (f *fakeMoves) plan(req api.MoveRequest) api.MovePlan {
	plan := api.MovePlan{}
	keys := []string{}
	for _, choice := range req.Sites {
		keys = append(keys, choice.Key)
		plan.Sites = append(plan.Sites, api.MovePlanSite{Key: choice.Key, Name: choice.Key, Movable: true})
		plan.Movable++
	}
	plan.Digest = digestOf([]any{req.Issuer, req.ToID, keys})
	return plan
}

func (f *fakeMoves) PlanIssuerMove(_ *http.Request, _ string, req api.MoveRequest) (api.MovePlan, error) {
	return f.plan(req), nil
}

func (f *fakeMoves) StartPlannedIssuerMove(_ context.Context, _ *http.Request, tenantID string, req api.MoveRequest) (api.MoveStatus, error) {
	if req.ToID == f.refuseIssuer {
		return api.MoveStatus{}, api.ErrStatus(http.StatusBadRequest, "the authority "+req.ToID+" is not connected")
	}
	if req.PreviewDigest != f.plan(req).Digest {
		return api.MoveStatus{}, api.ErrStatus(http.StatusConflict, "preview again")
	}
	id := orchestrator.IssuerMoveID(tenantID, f.subject, req.PreviewDigest)
	f.starts = append(f.starts, req)
	if f.moves[id] == nil {
		status := &api.MoveStatus{ID: id, CreatedBy: f.subject}
		for i, choice := range req.Sites {
			status.Sites = append(status.Sites, api.MoveSiteStatus{Ordinal: i, Key: choice.Key, Name: choice.Key, State: "served"})
		}
		f.moves[id] = status
	}
	return *f.moves[id], nil
}

func (f *fakeMoves) IssuerMoveStatus(_ context.Context, _, id string) (api.MoveStatus, bool, error) {
	if m := f.moves[id]; m != nil {
		return *m, true, nil
	}
	return api.MoveStatus{}, false, nil
}

func (f *fakeMoves) ContinueIssuerMoveAs(_ context.Context, _, id string) (api.MoveStatus, error) {
	for i := range f.moves[id].Sites {
		f.moves[id].Sites[i].State = "served"
	}
	return *f.moves[id], nil
}

func (f *fakeMoves) RollbackIssuerMoveAs(_ context.Context, _, id, _, _ string) (api.MoveStatus, error) {
	for i := range f.moves[id].Sites {
		f.moves[id].Sites[i].State = "rolled_back"
	}
	return *f.moves[id], nil
}

type queued struct{ entries []orchestrator.Entry }

func (q *queued) EnqueueIfAbsent(_ context.Context, _ pgx.Tx, e orchestrator.Entry) (bool, error) {
	q.entries = append(q.entries, e)
	return true, nil
}

type world struct {
	t      *testing.T
	ctx    context.Context
	st     *store.Store
	log    *events.Log
	s      *Service
	q      *queued
	moves  *fakeMoves
	tenant string
	clock  time.Time
	signer *jose.SigningKey
}

func as(ctx context.Context, subject string) context.Context {
	return events.ContextWithActor(ctx, events.Actor{Subject: subject})
}

func newWorld(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	st := databases.Open(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).
		Open(t, projections.WithEventProjection(NewProjection(st)))
	signer, err := jose.GenerateRSASigningKey("evidence")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, ctx: ctx, st: st, log: log, q: &queued{}, tenant: uuid.NewString(), clock: time.Now().UTC().Truncate(time.Second),
		signer: signer}
	w.moves = &fakeMoves{tenant: w.tenant, sites: map[string][]api.MoveSite{}, moves: map[string]*api.MoveStatus{}, subject: "operator"}
	w.s = w.service()
	return w
}

// service is what a control plane that starts again builds over the same data.
func (w *world) service() *Service {
	return &Service{Store: w.st, Log: w.log, Outbox: w.q, Claimable: []string{relay.KindADCSForestRead},
		Now: func() time.Time { return w.clock }, Signer: signerOf{w.signer}}
}

type signerOf struct{ key *jose.SigningKey }

func (s signerOf) SignArtifact(kind string, payload []byte) (string, error) {
	return s.key.SignArtifact(kind, payload)
}

func (w *world) exec(query string, args ...any) {
	w.t.Helper()
	if err := w.st.WithTenant(w.ctx, w.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(w.ctx, query, args...)
		return err
	}); err != nil {
		w.t.Fatal(err)
	}
}

// forest enrolls a relay, saves an AD CS source for it and adds the forest.
func (w *world) forest(name, dns string, configs ...string) Forest {
	w.t.Helper()
	agent, source := uuid.NewString(), uuid.NewString()
	w.exec(`INSERT INTO agents (id, tenant_id, name, status, version, roles, last_seen_at) VALUES ($1, $2, $3, 'active', 'test', '{network}', $4)`,
		agent, w.tenant, "relay-"+name, w.clock)
	source_config, err := json.Marshal(map[string]any{"url": "ldaps://dc." + dns + ":636", "configuration_dn": "CN=Configuration,DC=" + strings.ReplaceAll(dns, ".", ",DC="),
		"bind_dn": "CN=reader,DC=" + dns, "password_ref": "secret://adcs/" + name, "relay_agent_id": agent})
	if err != nil {
		w.t.Fatal(err)
	}
	w.exec(`INSERT INTO discovery_sources (id, tenant_id, kind, name, config, created_at, updated_at) VALUES ($1, $2, 'adcs', $3, $4, now(), now())`,
		source, w.tenant, "source-"+name, source_config)
	f, err := w.s.AddForest(as(w.ctx, "operator"), w.tenant, uuid.NewString(), ForestRequest{Name: name, DNSName: dns, SourceID: source, CAConfigs: configs})
	if err != nil {
		w.t.Fatal(err)
	}
	return f
}

// read queues a read and answers it as the relay does.
func (w *world) read(forestID string, report relay.ADCSForestReport) {
	w.t.Helper()
	before := len(w.q.entries)
	if _, err := w.s.Read(as(w.ctx, "operator"), w.tenant, forestID, uuid.NewString()); err != nil {
		w.t.Fatal(err)
	}
	if len(w.q.entries) != before+1 {
		w.t.Fatal("a read queues one job")
	}
	var intent relay.ADCSForestReadIntent
	if err := json.Unmarshal(w.q.entries[before].Payload, &intent); err != nil {
		w.t.Fatal(err)
	}
	report.ReadID, report.Page = intent.ReadID, intent.Page
	if err := relay.ValidateADCSForestReport(intent, report); err != nil {
		w.t.Fatal(err)
	}
	if err := w.s.RecordPage(w.ctx, w.tenant, intent, report); err != nil {
		w.t.Fatal(err)
	}
	// A report that arrives twice records once.
	if err := w.s.RecordPage(w.ctx, w.tenant, intent, report); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) certificate(serial, issuer, fingerprint string) {
	w.t.Helper()
	w.exec(`INSERT INTO certificates (id, tenant_id, subject, issuer, serial, fingerprint) VALUES ($1, $2, 'CN=web01', $3, $4, $5)`,
		uuid.NewString(), w.tenant, issuer, serial, fingerprint)
}

const (
	configA = `ca.a.example\Corp Issuing CA`
	configB = `ca.b.example\Corp Issuing CA`
	issuerA = "CN=Corp Issuing CA,DC=a,DC=example"
	issuerB = "CN=Corp Issuing CA,DC=b,DC=example"
)

func report(config, serial string, expires time.Time) relay.ADCSForestReport {
	return relay.ADCSForestReport{Done: true, TrustsRead: true, Certificates: []relay.ADCSForestCertificate{{CAConfig: config, RequestID: 7,
		Serial: serial, Template: "WebServer", Requester: `CORP\svc-web`, CommonName: "web01", NotAfter: expires}}}
}

func rights(permissions ...authz.Permission) func(context.Context, string) (func(authz.Permission) bool, error) {
	return func(context.Context, string) (func(authz.Permission) bool, error) {
		return func(p authz.Permission) bool { return slices.Contains(permissions, p) }, nil
	}
}

func refusedWith(t *testing.T, err error, words string) {
	t.Helper()
	var said refusal
	if !errors.As(err, &said) || !strings.Contains(said.sentence, words) {
		t.Fatalf("got %v, want a refusal that says %q", err, words)
	}
}

// Two forests with the same authority, template, account and host names: the
// whole program from the read to the evidence.
func TestProgramAcrossTwoForests(t *testing.T) {
	w := newWorld(t)
	operator := as(w.ctx, "operator")
	a := w.forest("alpha", "a.example", configA)
	b := w.forest("beta", "b.example", configB)

	// Nothing read is not an empty forest.
	got, err := w.s.reachOf(w.ctx, w.tenant, a)
	if err != nil || got.Known || got.Since == nil {
		t.Fatalf("a forest never read is unknown since a time: %+v %v", got, err)
	}
	view, err := w.s.view(w.ctx, w.tenant, a, true, true)
	if err != nil || view.Certificates != nil {
		t.Fatalf("a forest never read has no count: %+v %v", view, err)
	}

	expires := w.clock.Add(200 * 24 * time.Hour)
	ra := report(configA, "1a", expires)
	ra.Trusts = []relay.ADCSForestTrust{{Partner: "b.example", Direction: "both ways", Kind: "forest"}}
	w.read(a.ID, ra)
	w.read(b.ID, report(configB, "2b", expires))
	w.certificate("1a", issuerA, "aaaa")
	w.certificate("2b", issuerB, "bbbb")
	// The same serial under another authority's name is not this certificate.
	w.certificate("1a", "CN=Somebody Else", "cccc")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:a-web01", Kind: "managed", Name: "web01", Place: "host-a", Fingerprint: "aaaa"}}
	w.moves.sites[issuerB] = []api.MoveSite{{Key: "identity:b-web01", Kind: "managed", Name: "web01", Place: "host-b", Fingerprint: "bbbb"}}

	for _, f := range []struct {
		id, place, domain string
	}{{a.ID, "host-a", "CORP"}, {b.ID, "host-b", "CORP"}} {
		page, err := w.s.Certificates(w.ctx, w.moves, w.tenant, f.id, 100, "")
		if err != nil || len(page.Items) != 1 || !slices.Equal(page.Items[0].Places, []string{f.place}) || page.Items[0].Requester != `CORP\svc-web` {
			t.Fatalf("certificates of one forest hold only its own: %+v %v", page, err)
		}
	}
	deps, err := w.s.Dependencies(w.ctx, w.moves, w.tenant, a.ID, false)
	if err != nil || len(deps.Authorities) != 1 || deps.Authorities[0].Placed != 1 || deps.Trusts[0].Forest != "beta" {
		t.Fatalf("dependencies: %+v %v", deps, err)
	}

	// The plan: one group per forest, wave 1.
	req := ProgramRequest{Name: "Acquisition", Windows: []Window{{Wave: 1, From: w.clock.Add(-time.Hour), Until: w.clock.Add(24 * time.Hour)}}, Groups: []Group{
		{ForestID: a.ID, CAConfig: configA, IssuerSource: "private", IssuerID: "new-ca", Approver: "anna", Wave: 1},
		{ForestID: b.ID, CAConfig: configB, IssuerSource: "private", IssuerID: "new-ca", Approver: "bert", Wave: 1},
	}}
	_, err = w.s.SaveProgram(operator, w.tenant, uuid.NewString(), uuid.NewString(), req, rights())
	refusedWith(t, err, "cannot approve")
	pid, err := w.s.SaveProgram(operator, w.tenant, uuid.NewString(), uuid.NewString(), req, rights(authz.CertsIssue))
	if err != nil {
		t.Fatal(err)
	}
	program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || len(program.Groups) != 2 || program.Groups[0].State != "waiting_approval" {
		t.Fatalf("program: %+v %v", program, err)
	}
	groupA, groupB := program.Groups[0], program.Groups[1]

	// Only the named approver decides, on what they were shown.
	decide := func(g GroupView, subject string, approve bool, digest string) error {
		return w.s.Decide(as(w.ctx, subject), w.moves, w.tenant, pid, g.ID, subject, uuid.NewString(), DecisionRequest{Approve: approve, Reason: "checked", Digest: digest})
	}
	refusedWith(t, decide(groupA, "bert", true, groupA.Digest), "named approver")
	refusedWith(t, decide(groupA, "anna", true, "sha256:old"), "changed since you read it")
	if err := decide(groupB, "bert", false, groupB.Digest); err != nil {
		t.Fatal(err)
	}

	request := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(operator)
	result, err := w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1)
	if err != nil || result.Groups[0].Started || result.Groups[1].Started {
		t.Fatalf("nothing starts without an approval: %+v %v", result, err)
	}
	if err := decide(groupA, "anna", true, groupA.Digest); err != nil {
		t.Fatal(err)
	}
	if err := decide(groupB, "bert", true, groupB.Digest); err != nil {
		t.Fatal(err)
	}

	// The second forest goes away in the middle: its read fails.
	w.clock = w.clock.Add(time.Minute)
	w.read(b.ID, relay.ADCSForestReport{Error: "certutil could not read " + configB + " from this relay"})
	bNow, err := w.s.Forest(w.ctx, w.tenant, b.ID)
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := w.s.view(w.ctx, w.tenant, bNow, true, true)
	if err != nil || unknown.Reach.Known || unknown.Reach.Since == nil || unknown.Certificates == nil || *unknown.Certificates != 1 {
		t.Fatalf("an unreachable forest keeps what was read and is unknown since then: %+v %v", unknown, err)
	}
	preview, err := w.s.Preview(w.moves, request, w.tenant, pid)
	if err != nil || !preview.Groups[0].CanStart || preview.Groups[1].CanStart || !strings.Contains(preview.Groups[1].Why, "unknown since") {
		t.Fatalf("preview: %+v %v", preview, err)
	}
	result, err = w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1)
	if err != nil || !result.Groups[0].Started || result.Groups[1].Started || !strings.Contains(result.Groups[1].Detail, "unknown since") {
		t.Fatalf("one forest starts, the unknown one says why: %+v %v", result, err)
	}
	if len(w.moves.starts) != 1 || len(w.moves.starts[0].Sites) != 1 || w.moves.starts[0].Sites[0].Key != "identity:a-web01" {
		t.Fatalf("only the forest's own site moves: %+v", w.moves.starts)
	}

	// A control plane that starts again, with a read model rebuilt from the
	// events, sees the same.
	if err := NewProjection(w.st).Reset(w.ctx); err != nil {
		t.Fatal(err)
	}
	projection := NewProjection(w.st)
	if err := w.log.Replay(w.ctx, 0, func(e events.Event) error { return projection.Apply(w.ctx, e) }); err != nil {
		t.Fatal(err)
	}
	w.s = w.service()
	program, err = w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || program.Groups[0].State != "moved" || program.Groups[1].State != "approved" || program.Groups[1].Reach.Known {
		t.Fatalf("after a restart: %+v %v", program, err)
	}
	// Starting again does not move the first forest twice.
	if result, err = w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1); err != nil || result.Groups[0].Started {
		t.Fatalf("a moved group does not start again: %+v %v", result, err)
	}

	// The forest comes back; its group starts, then is taken back.
	w.clock = w.clock.Add(time.Minute)
	w.read(b.ID, report(configB, "2b", expires))
	result, err = w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1)
	if err != nil || !result.Groups[1].Started {
		t.Fatalf("the returned forest starts: %+v %v", result, err)
	}
	if err := w.s.Rollback(operator, w.moves, w.tenant, pid, groupB.ID, "rollback-1", RollbackRequest{Reason: "a client does not trust the new CA"}); err != nil {
		t.Fatal(err)
	}
	program, err = w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || program.Groups[0].State != "moved" || program.Groups[1].State != "rolled_back" {
		t.Fatalf("one group is taken back, the other stays: %+v %v", program, err)
	}

	// A moved certificate no longer depends on the old authority; one that was
	// taken back does, although the free list of sites may no longer name it.
	w.moves.sites = map[string][]api.MoveSite{}
	deps, err = w.s.Dependencies(w.ctx, w.moves, w.tenant, a.ID, false)
	if err != nil || deps.Authorities[0].Moved != 1 || deps.Authorities[0].Placed != 0 || deps.Authorities[0].Unplaced != 0 {
		t.Fatalf("moved: %+v %v", deps.Authorities, err)
	}
	page, err := w.s.Certificates(w.ctx, w.moves, w.tenant, b.ID, 100, "")
	if err != nil || len(page.Items) != 1 || len(page.Items[0].Places) != 1 || !strings.HasSuffix(page.Items[0].Places[0], "(taken back)") {
		t.Fatalf("taken back: %+v %v", page.Items, err)
	}

	// Retirement: what still depends on each authority.
	retirement, err := w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
	if err != nil {
		t.Fatal(err)
	}
	unmet := func(a AuthorityRetirement) (out []string) {
		for _, c := range a.Criteria {
			if !c.Met {
				out = append(out, c.Name)
			}
		}
		return out
	}
	if got := unmet(retirement.Authorities[0]); !slices.Equal(got, []string{"no_templates_published", "no_pending_requests"}) {
		t.Fatalf("alpha: %v", got)
	}
	if got := unmet(retirement.Authorities[1]); !slices.Contains(got, "sites_moved") {
		t.Fatalf("beta: %v", got)
	}
	refusedWith(t, w.s.Retire(operator, w.moves, w.tenant, pid, RetireRequest{ForestID: a.ID, Authority: configA}), "cannot be retired yet")
	// Beta leaves its certificate at the old authority, with a reason.
	refusedWith(t, w.s.Accept(as(w.ctx, "anna"), w.moves, w.tenant, pid, "anna", "x1", ExceptionRequest{ForestID: b.ID, Authority: configB, Serial: "2b", Reason: "r"}), "named approver")
	if err := w.s.Accept(as(w.ctx, "bert"), w.moves, w.tenant, pid, "bert", "x2", ExceptionRequest{ForestID: b.ID, Authority: configB, Serial: "2b", Reason: "switched off next month"}); err != nil {
		t.Fatal(err)
	}
	// The administrator removes the templates, discovery sees it, the CA database
	// read finds nothing pending.
	w.publication(a, "ca.a.example", `{"name":"Corp Issuing CA","dns_name":"ca.a.example","templates":[]}`, w.clock)
	w.databaseRead(a, w.clock, 1, true, false, 0)
	// The move covered web01. The same old certificate still runs on web02.
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:a-web02", Kind: "managed", Name: "web02", Place: "host-a2", Fingerprint: "AAAA"}}
	deps, err = w.s.Dependencies(w.ctx, w.moves, w.tenant, a.ID, false)
	if err != nil || deps.Authorities[0].Placed != 1 || !slices.Contains(deps.Authorities[0].Hosts, "web02 at host-a2") {
		t.Errorf("a second copy disappeared from dependencies: %+v %v", deps, err)
	}
	program, err = w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil || len(program.Groups) != 2 || len(program.Groups[0].Pending) != 1 || program.Groups[0].Pending[0].Key != "identity:a-web02" {
		t.Errorf("the operator cannot move the remaining copy: %+v %v", program.Groups, err)
	}
	retirement, err = w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
	if err != nil || retirement.Authorities[0].Ready || len(retirement.Authorities[0].Remaining) != 1 || !slices.Contains(retirement.Authorities[0].Remaining[0].Places, "web02 at host-a2") {
		t.Errorf("one moved site hid another live site: %+v %v", retirement, err)
	}
	refusedWith(t, w.s.Retire(operator, w.moves, w.tenant, pid, RetireRequest{ForestID: a.ID, Authority: configA}), "cannot be retired yet")
	delete(w.moves.sites, issuerA)
	if err := w.s.Retire(operator, w.moves, w.tenant, pid, RetireRequest{ForestID: a.ID, Authority: configA}); err != nil {
		t.Fatal(err)
	}
	later := report(configA, "1a", expires)
	later.Certificates = append(later.Certificates, relay.ADCSForestCertificate{CAConfig: configA, RequestID: 9, Serial: "9f", NotAfter: expires})
	w.clock = w.clock.Add(time.Minute)
	w.read(a.ID, later)
	retirement, err = w.s.Retirement(w.ctx, w.moves, w.tenant, pid)
	if err != nil || retirement.Authorities[0].RetiredAt == nil || retirement.Authorities[0].IssuedSince != 1 {
		t.Fatalf("a certificate first observed after retirement is counted: %+v %v", retirement, err)
	}

	// Evidence verifies with the public key alone, and not after a change.
	evidence, err := w.s.Evidence(w.ctx, w.moves, w.tenant, pid, "auditor")
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := w.signer.PublicJWKS()
	if err != nil {
		t.Fatal(err)
	}
	public, err := jose.ParseJWKSet(jwks)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := public.VerifyArtifact(evidence.Signed, jose.ArtifactADCSForestsEvidence)
	if err != nil {
		t.Fatal(err)
	}
	var manifest evidenceManifest
	if err := json.Unmarshal(payload, &manifest); err != nil || len(manifest.Forests) != 2 || manifest.Forests[0].Forest != "alpha" || manifest.Rows == 0 {
		t.Fatalf("manifest: %s %v", payload, err)
	}
	if _, err := public.VerifyArtifact(evidence.Signed, jose.ArtifactEstateEvidence); err == nil {
		t.Fatal("the evidence is signed as this kind only")
	}

	// Core keeps all migration safeguards even with no commercial code.
	if _, err = w.s.AddForest(operator, w.tenant, uuid.NewString(), ForestRequest{}); err == nil {
		t.Fatal("registered a forest with no approved source")
	}
	if err := w.s.ReadDue(w.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.Evidence(w.ctx, w.moves, w.tenant, pid, "auditor"); err != nil {
		t.Fatal(err)
	}
	if err := w.s.Rollback(operator, w.moves, w.tenant, pid, groupA.ID, "rollback-2", RollbackRequest{Reason: "go back"}); err != nil {
		t.Fatal(err)
	}
	// Another organization sees none of it.
	if other, err := w.s.Forests(w.ctx, uuid.NewString()); err != nil || len(other) != 0 {
		t.Fatalf("tenants are apart: %v %v", other, err)
	}
}

// A stop between naming a move and starting it continues the same move.
func TestStopBetweenNamingAndStartingAMove(t *testing.T) {
	w := newWorld(t)
	operator := as(w.ctx, "operator")
	a := w.forest("alpha", "a.example", configA)
	w.read(a.ID, report(configA, "1a", w.clock.Add(100*24*time.Hour)))
	w.certificate("1a", issuerA, "aaaa")
	w.moves.sites[issuerA] = []api.MoveSite{{Key: "identity:web01", Kind: "managed", Name: "web01", Place: "host-a", Fingerprint: "aaaa"}}
	pid, err := w.s.SaveProgram(operator, w.tenant, uuid.NewString(), uuid.NewString(), ProgramRequest{Name: "p",
		Windows: []Window{{Wave: 1, From: w.clock.Add(-time.Hour), Until: w.clock.Add(time.Hour)}},
		Groups:  []Group{{ForestID: a.ID, CAConfig: configA, IssuerSource: "private", IssuerID: "new-ca", Approver: "anna", Wave: 1}}}, rights(authz.CertsIssue))
	if err != nil {
		t.Fatal(err)
	}
	program, err := w.s.Program(w.ctx, w.moves, w.tenant, pid)
	if err != nil {
		t.Fatal(err)
	}
	g := program.Groups[0]
	if err := w.s.Decide(as(w.ctx, "anna"), w.moves, w.tenant, pid, g.ID, "anna", "d1", DecisionRequest{Approve: true, Digest: g.Digest}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", nil).WithContext(operator)
	// The first start fails after the move was named.
	w.moves.refuseIssuer = "new-ca"
	result, err := w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1)
	if err != nil || result.Groups[0].Started || !strings.Contains(result.Groups[0].Detail, "not connected") {
		t.Fatalf("a failed start says why: %+v %v", result, err)
	}
	w.moves.refuseIssuer = ""
	w.s = w.service()
	result, err = w.s.StartWave(w.moves, request, w.tenant, pid, "operator", 1)
	if err != nil || !result.Groups[0].Started {
		t.Fatalf("the start runs again: %+v %v", result, err)
	}
	records, err := w.s.groups(w.ctx, w.tenant, pid)
	if err != nil || len(records[g.ID].Moves) != 1 || len(w.moves.moves) != 1 {
		t.Fatalf("one move, named once: %+v %v", records[g.ID].Moves, err)
	}
}
