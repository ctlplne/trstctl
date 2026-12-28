// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var databases = serving.Databases{ExtraMigrations: []fs.FS{accessreviews.MigrationsFS()}}

func TestMain(m *testing.M) { os.Exit(databases.Run(m)) }

type world struct {
	t       *testing.T
	tenant  string
	st      *store.Store
	log     *events.Log
	orch    *orchestrator.Orchestrator
	key     *jose.SigningKey
	clock   time.Time
	mode    license.Mode
	service *accessreviews.Service
	api     *api.API
}

func newWorld(t *testing.T) *world {
	t.Helper()
	st := databases.Open(t)
	log, _ := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true}).
		Open(t, projections.WithEventProjection(accessreviews.NewProjection(st)))
	key, err := jose.GenerateRSASigningKey("audit")
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, tenant: uuid.NewString(), st: st, log: log, key: key, clock: time.Now().UTC().Truncate(time.Second), mode: license.ModeEnabled}
	w.orch = orchestrator.NewOrchestrator(log, st, orchestrator.NewOutbox(st))
	w.ok(w.orch.RegisterTenant(t.Context(), w.tenant, "Access reviews", "register"))
	w.start()
	return w
}

// start builds the service and the API anew, as a restart of the program does:
// nothing but the database and the event log carries over.
func (w *world) start() {
	w.service = &accessreviews.Service{Store: w.st, Log: w.log, Outbox: orchestrator.NewOutbox(w.st), Signer: w.key,
		Mode: func() license.Mode { return w.mode }, Now: func() time.Time { return w.clock }}
	w.api = w.newAPI(api.WithAccessCampaigns(w.service))
}

func (w *world) newAPI(options ...api.Option) *api.API {
	var a *api.API
	options = append(options, api.WithPrincipalResolver(func(r *http.Request) (authz.Principal, error) {
		p, ok, err := a.MemberPrincipal(r.Context(), w.tenant, r.Header.Get("X-Test-Subject"))
		if err == nil && !ok {
			err = errUnknown
		}
		return p, err
	}))
	a = api.New(w.st, orchestrator.NewIdempotency(w.st), w.orch, options...)
	return a
}

type unknown struct{}

func (unknown) Error() string { return "unknown" }

var errUnknown = unknown{}

func (w *world) ok(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) member(subject string, roles ...string) {
	w.t.Helper()
	w.memberAt(subject, subject+"@x.test", roles...)
}

func (w *world) memberAt(subject, email string, roles ...string) {
	w.t.Helper()
	_, err := w.orch.UpsertTenantMember(w.t.Context(), w.tenant, store.TenantMember{TenantID: w.tenant, Subject: subject, DisplayName: strings.ToUpper(subject[:1]) + subject[1:],
		Email: email, Roles: roles, Source: "manual", Status: "active"})
	w.ok(err)
}

func (w *world) role(name string, permissions ...authz.Permission) {
	w.t.Helper()
	var list []string
	for _, p := range permissions {
		list = append(list, string(p))
	}
	_, err := w.orch.DefineTenantCustomRole(w.t.Context(), w.tenant, projections.TenantCustomRoleUpserted{Name: name, Permissions: list})
	w.ok(err)
}

func (w *world) owner(kind store.OwnerKind, name, email, unit string, chain ...string) store.Owner {
	w.t.Helper()
	raw, err := json.Marshal(chain)
	w.ok(err)
	o, err := w.orch.CreateOwnerRecord(w.t.Context(), store.Owner{TenantID: w.tenant, Kind: kind, Name: name, Email: email, BusinessUnit: unit,
		ApplicationID: strings.ToLower(unit), Environment: "production", EscalationChain: raw})
	w.ok(err)
	return o
}

func (w *world) token(subject string, scopes ...string) string {
	w.t.Helper()
	record, _, err := w.orch.CreateAPIToken(w.t.Context(), w.tenant, subject, scopes, nil)
	w.ok(err)
	return record.ID
}

// call makes one request as a member and decodes the answer.
func (w *world) call(subject, method, path string, body any, out any) (int, string) {
	w.t.Helper()
	raw, err := json.Marshal(body)
	w.ok(err)
	if body == nil {
		raw = nil
	}
	r := httptest.NewRequestWithContext(context.WithoutCancel(w.t.Context()), method, path, bytes.NewReader(raw))
	r.Header.Set("X-Test-Subject", subject)
	r.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		r.Header.Set("Idempotency-Key", uuid.NewString())
	}
	res := httptest.NewRecorder()
	w.api.ServeHTTP(res, r)
	if res.Code < 300 && out != nil {
		w.ok(json.Unmarshal(res.Body.Bytes(), out))
	}
	return res.Code, res.Body.String()
}

func (w *world) must(subject, method, path string, body, out any) {
	w.t.Helper()
	if code, text := w.call(subject, method, path, body, out); code >= 300 {
		w.t.Fatalf("%s %s as %s: %d %s", method, path, subject, code, text)
	}
}

func (w *world) tick() {
	w.t.Helper()
	w.ok(w.service.Tick(w.t.Context(), w.tenant))
}

func (w *world) round(subject, id string) accessreviews.RoundView {
	w.t.Helper()
	var out accessreviews.RoundView
	w.must(subject, http.MethodGet, "/api/v1/access/campaign-rounds/"+id, nil, &out)
	return out
}

func row(t *testing.T, v accessreviews.RoundView, ref string) accessreviews.ItemView {
	t.Helper()
	for _, it := range v.Items {
		if it.Ref == ref {
			return it
		}
	}
	var have []string
	for _, it := range v.Items {
		have = append(have, it.Ref)
	}
	t.Fatalf("no row %s in %v", ref, have)
	return accessreviews.ItemView{}
}

// messages lists who was asked what, from the outbox.
func (w *world) messages() []notify.Alert {
	w.t.Helper()
	rows, err := w.st.ListNotificationOutboxPage(w.t.Context(), w.tenant, 0, 500, "")
	w.ok(err)
	var out []notify.Alert
	for _, r := range rows {
		if r.Destination != notify.DestinationAccessReview {
			continue
		}
		var a notify.Alert
		w.ok(json.Unmarshal(r.Payload, &a))
		out = append(out, a)
	}
	return out
}

func (w *world) told(email, contains string) int {
	n := 0
	for _, a := range w.messages() {
		if a.Recipient != nil && a.Recipient.Email == email && strings.Contains(a.Detail, contains) {
			n++
		}
	}
	return n
}
