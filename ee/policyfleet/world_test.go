// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/estate"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/tenantseal"
)

const (
	syncRole      = "sitesync"
	releaseReader = "releasereader"
)

// plainCipher stands in for the tenant key: the test keeps no real secret.
type plainCipher struct{}

func (plainCipher) Seal(p, aad []byte) ([]byte, error) { return append(bytes.Clone(aad), p...), nil }
func (plainCipher) Open(c, aad []byte) ([]byte, error) {
	if !bytes.HasPrefix(c, aad) {
		return nil, errors.New("sealed for something else")
	}
	return bytes.Clone(c[len(aad):]), nil
}
func (plainCipher) WithTenant(_ context.Context, _ string, fn func(tenantseal.Cipher) error) error {
	return fn(plainCipher{})
}

// installation is one trstctl with its own database, event log, key and API.
type installation struct {
	t      *testing.T
	name   string
	tenant string
	svc    *Service
	est    *estate.Service
	api    *api.API
	log    *events.Log
	orch   *orchestrator.Orchestrator
	key    *jose.SigningKey
	mode   license.Mode
	// at the site
	center string
	// at the center
	siteID      string
	unreachable bool
}

type world struct {
	t      *testing.T
	clock  time.Time
	center *installation
}

func (w *world) newInstallation(name string, twoPeople bool) *installation {
	t := w.t
	t.Helper()
	st, log := newStore(t)
	key, err := jose.GenerateRSASigningKey(name)
	if err != nil {
		t.Fatal(err)
	}
	in := &installation{t: t, name: name, tenant: uuid.NewString(), log: log, key: key, mode: license.ModeEnabled}
	clock := func() time.Time { return w.clock }
	mode := func() license.Mode { return in.mode }
	in.est = &estate.Service{Store: st, Log: log, Signer: key, Now: clock}
	in.svc = &Service{Store: st, Log: log, Outbox: orchestrator.NewOutbox(st), Crypto: plainCipher{}, Signer: key, Mode: mode, Now: clock}
	in.build(twoPeople)
	return in
}

// build makes the API over what the installation holds, as a start of the program does.
func (in *installation) build(twoPeople bool) {
	t := in.t
	t.Helper()
	engine, err := policy.NewLive(policy.Config{Module: policy.BaseModule, Log: in.log})
	if err != nil {
		t.Fatal(err)
	}
	gate := api.MutationGate{Policy: engine}
	if twoPeople {
		gate.RequireApproval = true
	}
	st := in.svc.Store
	in.orch = orchestrator.NewOrchestrator(in.log, st, in.svc.Outbox)
	in.api = api.New(st, orchestrator.NewIdempotency(st), in.orch, api.WithEventLog(in.log), api.WithInsecureHeaderResolver(),
		api.WithRoles(authz.Role{Name: syncRole, Permissions: []authz.Permission{authz.PolicyFleetSync}},
			authz.Role{Name: releaseReader, Permissions: []authz.Permission{authz.PolicyFleetRead}}),
		api.WithMutationGate(gate), api.WithPolicyFleet(in.svc))
}

// restart forgets everything that the running program held in memory.
func (in *installation) restart() {
	old := in.svc
	in.svc = &Service{Store: old.Store, Log: old.Log, Outbox: orchestrator.NewOutbox(old.Store), Crypto: old.Crypto,
		Signer: old.Signer, Mode: old.Mode, Now: old.Now, Client: old.Client}
	in.build(false)
}

// send makes a request as a person with roles. into gets a successful answer.
func (in *installation) send(method, path, subject, roles string, body, into any) (int, string) {
	t := in.t
	t.Helper()
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(method, "/api/v1"+path, bytes.NewReader(raw))
	r.Header.Set("X-Tenant-ID", in.tenant)
	r.Header.Set("X-Subject", subject)
	r.Header.Set("X-Roles", roles)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Idempotency-Key", uuid.NewString())
	rec := httptest.NewRecorder()
	in.api.ServeHTTP(rec, r)
	if into != nil && rec.Code < 300 {
		if err := json.Unmarshal(rec.Body.Bytes(), into); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return rec.Code, rec.Body.String()
}

// do is send as an administrator, expecting success.
func (in *installation) do(method, path string, body, into any) {
	in.t.Helper()
	if code, out := in.send(method, path, "admin@"+in.name, "admin", body, into); code >= 300 {
		in.t.Fatalf("%s at %s: %s %d %s", path, in.name, method, code, out)
	}
}

// refused expects an answer with this status that says these words.
func (in *installation) refused(method, path string, body any, status int, words string) {
	in.t.Helper()
	code, out := in.send(method, path, "admin@"+in.name, "admin", body, nil)
	if code != status || !strings.Contains(out, words) {
		in.t.Fatalf("%s %s at %s = %d %s; want %d with %q", method, path, in.name, code, out, status, words)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// network lets a site reach the center, as the reader that holds key.
func (w *world) network(site *installation, key, reader string) func(Center) (*http.Client, error) {
	return func(Center) (*http.Client, error) {
		return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			if site.unreachable {
				return nil, errors.New("no route to host")
			}
			if r.Header.Get("Authorization") != "Bearer "+key {
				return &http.Response{StatusCode: http.StatusUnauthorized, Body: io.NopCloser(strings.NewReader(""))}, nil
			}
			served := r.Clone(context.Background())
			served.Header.Del("Authorization")
			served.Header.Set("X-Tenant-ID", w.center.tenant)
			served.Header.Set("X-Subject", reader)
			served.Header.Set("X-Roles", syncRole)
			served.RequestURI = ""
			rec := httptest.NewRecorder()
			w.center.api.ServeHTTP(rec, served)
			if rec.Code >= http.StatusMultipleChoices {
				w.t.Logf("%s %s: %d %s", r.Method, r.URL.Path, rec.Code, rec.Body.String())
			}
			return rec.Result(), nil
		})}, nil
	}
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, clock: time.Now().UTC().Truncate(time.Second)}
	w.center = w.newInstallation("center", false)
	return w
}

// join registers a site with the center and makes it accept the center. A site
// with network fetches its offers; the others carry files.
func (w *world) join(name string, network bool, kinds ...string) *installation {
	t := w.t
	t.Helper()
	ctx := t.Context()
	site := w.newInstallation(name, false)
	share, err := site.est.Allow(ctx, site.tenant, uuid.NewString(), estate.ShareRequest{Center: "hq", Reader: "hq", ExpiresAt: w.clock.AddDate(1, 0, 0)}, func(authz.Permission) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	registered, err := w.center.est.Register(ctx, w.center.tenant, uuid.NewString(), estate.RegisterRequest{Name: name, BusinessUnit: "IT", Card: *share.Card, Fingerprint: share.Card.Fingerprint}, false)
	if err != nil {
		t.Fatal(err)
	}
	site.siteID = registered.ID
	reader := "site-" + name
	var card Card
	w.center.do("POST", "/policy-fleet/sites", EnrollRequest{InstallationID: registered.ID, Center: "Security office", Reader: reader}, &card)
	if len(kinds) == 0 {
		kinds = []string{"profiles", "policy", "owners", "notification_channels"}
	}
	accept := AcceptRequest{Card: card, Fingerprint: card.Fingerprint, Kinds: kinds}
	body := map[string]any{"card": accept.Card, "fingerprint": accept.Fingerprint, "kinds": accept.Kinds}
	if network {
		site.svc.Client = w.network(site, "key-"+name, reader)
		body["url"], body["token"] = "https://center.example", "key-"+name
	}
	var center CenterView
	site.do("POST", "/policy-fleet/centers", body, &center)
	site.center = center.ID
	return site
}

func profile(name, validity string) api.BaselineProfile {
	return api.BaselineProfile{Name: name, Spec: json.RawMessage(`{"allowed_key_algorithms":["ECDSA"],"allowed_protocols":["acme"],"max_validity":"` + validity + `"}`)}
}

// publish drafts a release at the center and publishes it.
func (w *world) publish(name string, cs api.ChangeSet) Release {
	w.t.Helper()
	var release Release
	cs.Name = name
	w.center.do("POST", "/policy-fleet/releases", DraftRequest{Name: name, ChangeSet: cs}, &release)
	w.center.do("POST", "/policy-fleet/releases/"+release.ID+"/publish", ReasonRequest{Reason: "reviewed"}, &release)
	return release
}

func (w *world) start(release Release, stages ...[]*installation) Rollout {
	w.t.Helper()
	req := StartRequest{ReleaseID: release.ID}
	for _, stage := range stages {
		var ids []string
		for _, site := range stage {
			ids = append(ids, site.siteID)
		}
		req.Stages = append(req.Stages, ids)
	}
	var rollout Rollout
	w.center.do("POST", "/policy-fleet/rollouts", req, &rollout)
	return rollout
}

// check fetches the newest offer at a site with network.
func (in *installation) check() CenterView {
	in.t.Helper()
	w := CenterView{}
	in.do("POST", "/policy-fleet/centers/"+in.center+"/check", nil, &w)
	return w
}

// report sends how a site stands to the center, over the network.
func (in *installation) report() {
	in.t.Helper()
	if err := in.svc.Send(in.t.Context(), in.tenant, in.center); err != nil {
		in.t.Fatalf("report of %s: %v", in.name, err)
	}
}

// carryOffer and carryReport move the documents of a site without network.
func (w *world) carryOffer(site *installation) CenterView {
	w.t.Helper()
	var offer Signed
	w.center.do("GET", "/policy-fleet/offers/"+site.center, nil, &offer)
	var out CenterView
	site.do("POST", "/policy-fleet/centers/"+site.center+"/offer", offer, &out)
	return out
}

func (w *world) carryReport(site *installation) {
	w.t.Helper()
	var report Signed
	site.do("GET", "/policy-fleet/centers/"+site.center+"/report", nil, &report)
	w.center.do("POST", "/policy-fleet/offers/"+site.center+"/report", report, nil)
}

func (in *installation) preview(keep ...Ref) Preview {
	in.t.Helper()
	var out Preview
	in.do("POST", "/policy-fleet/centers/"+in.center+"/release-preview", PreviewRequest{Keep: keep}, &out)
	return out
}

// approve is the second person of this installation deciding every waiting profile change.
func (in *installation) approve() {
	in.t.Helper()
	waiting, err := in.orch.ListProfileEditApprovals(in.t.Context(), in.tenant)
	if err != nil {
		in.t.Fatal(err)
	}
	for _, request := range waiting {
		if request.State != "awaiting_approval" {
			continue
		}
		if code, out := in.send("POST", "/profiles/approvals/"+request.ID+"/approvals", "second@"+in.name, "admin", nil, nil); code >= 300 {
			in.t.Fatalf("approve: %d %s", code, out)
		}
	}
}

// applyApproved applies, and where a profile waits for a second person, has that
// person approve and applies again.
func (in *installation) applyApproved(keep ...Keep) CenterView {
	in.t.Helper()
	view := in.apply(keep...)
	if view.State != StatePending {
		return view
	}
	in.approve()
	return in.apply(keep...)
}

// apply previews and applies, keeping what is named.
func (in *installation) apply(keep ...Keep) CenterView {
	in.t.Helper()
	var refs []Ref
	for _, k := range keep {
		refs = append(refs, Ref{Kind: k.Kind, Key: k.Key})
	}
	plan := in.preview(refs...)
	var out CenterView
	in.do("POST", "/policy-fleet/centers/"+in.center+"/apply", ApplyRequest{PlanDigest: plan.Plan.PlanDigest, Keep: keep}, &out)
	return out
}

func (w *world) sites() map[string]SiteView {
	w.t.Helper()
	var page Page[SiteView]
	w.center.do("GET", "/policy-fleet/sites", nil, &page)
	out := map[string]SiteView{}
	for _, s := range page.Items {
		out[s.Name] = s
	}
	return out
}

func (w *world) rollout(id string) Rollout {
	w.t.Helper()
	var page Page[Rollout]
	w.center.do("GET", "/policy-fleet/rollouts", nil, &page)
	for _, r := range page.Items {
		if r.ID == id {
			return r
		}
	}
	w.t.Fatalf("no rollout %s", id)
	return Rollout{}
}

// validity is the ceiling of the active profile of an installation.
func (in *installation) validity(name string) string {
	in.t.Helper()
	p, err := in.svc.Store.GetActiveProfile(in.t.Context(), in.tenant, name)
	if err != nil {
		return ""
	}
	var spec struct {
		MaxValidity string `json:"max_validity"`
	}
	if err := json.Unmarshal(p.Spec, &spec); err != nil {
		in.t.Fatal(err)
	}
	return spec.MaxValidity
}

// local changes a profile with the installation's own free change set.
func (in *installation) local(name, validity string) {
	in.t.Helper()
	cs := api.ChangeSet{Name: "local change", Profiles: []api.BaselineProfile{profile(name, validity)}}
	var plan api.ChangePlan
	in.do("POST", "/changes/plan", cs, &plan)
	var applied api.ChangeApplication
	in.do("POST", "/changes/apply", api.ChangeApplyRequest{ChangeSet: cs, PlanDigest: plan.PlanDigest}, &applied)
	in.approve()
	if got := in.validity(name); got != validity {
		in.t.Fatalf("local change: %q, %+v", got, applied.Results)
	}
}

func (in *installation) outboxed(destination string) int {
	in.t.Helper()
	n := 0
	if err := in.svc.Store.WithTenant(in.t.Context(), in.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(in.t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2`, in.tenant, destination).Scan(&n)
	}); err != nil {
		in.t.Fatal(err)
	}
	return n
}

type eventsEvent = events.Event

// adminContext is the request context of the installation's administrator, taken
// from a request that the API authenticated.
func adminContext(in *installation) context.Context {
	var got context.Context
	in.t.Helper()
	probe := &probeService{Service: in.svc, take: func(ctx context.Context) { got = ctx }}
	a := api.New(in.svc.Store, orchestrator.NewIdempotency(in.svc.Store), orchestrator.NewOrchestrator(in.log, in.svc.Store, in.svc.Outbox),
		api.WithEventLog(in.log), api.WithInsecureHeaderResolver(), api.WithPolicyFleet(probe))
	in.svc.Attach(in.api)
	r := httptest.NewRequest("GET", "/api/v1/policy-fleet/centers", nil)
	r.Header.Set("X-Tenant-ID", in.tenant)
	r.Header.Set("X-Subject", "admin@"+in.name)
	r.Header.Set("X-Roles", "admin")
	a.ServeHTTP(httptest.NewRecorder(), r)
	if got == nil {
		in.t.Fatal("no request context")
	}
	return got
}

type probeService struct {
	*Service
	take func(context.Context)
}

func (p *probeService) Attach(*api.API) {}

func (p *probeService) ServePolicyFleet(_ *api.API, _ string, w http.ResponseWriter, r *http.Request) {
	p.take(context.WithoutCancel(r.Context()))
	w.WriteHeader(http.StatusOK)
}
