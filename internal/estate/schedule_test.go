// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrettext"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/tenantseal"
)

func scheduleOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func rebuildEstate(t *testing.T, s *Service) {
	t.Helper()
	p := projections.New(s.Store, projections.WithCanonicalEventSource(s.Log), projections.WithEventProjection(NewProjection(s.Store)))
	scheduleOK(t, p.Rebuild(t.Context(), s.Log))
}

// These rows have the columns the older binary wrote. Neither a queued
// upload nor a working upload with an expired claim may start after upgrade.
func TestLegacyUploadsWaitForFreshSubmission(t *testing.T) {
	w := newWorld(t)
	ctx, s := t.Context(), w.center
	for _, state := range []string{uploadQueued, uploadWorking} {
		m := w.join(state, "north", everyPart)
		m.doc = inventory("team", "active")
		bundle := w.export(m)
		data, err := json.Marshal(bundle)
		scheduleOK(t, err)
		scheduleOK(t, s.Store.WithTenant(ctx, center, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO estate_uploads (tenant_id, installation_id, bundle, source, state, received_at, data_taken_at, claimed_at)
				VALUES ($1, $2, $3, 'file', $4, $5, $5, $6)`, center, m.id, data, state, s.now(), s.now().Add(-2*uploadStale))
			return err
		}))
		for attempt := 0; attempt < 2; attempt++ {
			if attempt == 1 {
				rebuildEstate(t, s)
			}
			id, _, _, err := s.claim(ctx, center)
			scheduleOK(t, err)
			uploads, err := s.Uploads(ctx, center)
			scheduleOK(t, err)
			if id != "" || uploads[m.id].State != "held" || uploads[m.id].Error == "" {
				t.Fatal("an earlier upload must wait for resubmission")
			}
		}
		if _, err := s.SetSchedule(ctx, center, m.id, true); err == nil {
			t.Fatal("a file-only site must not have a network schedule")
		}
		// A fresh signed submission is allowed even without any collection schedule.
		_, err = s.Receive(ctx, center, m.id, bundle, MethodFile)
		scheduleOK(t, err)
		id, source, raw, err := s.claim(ctx, center)
		scheduleOK(t, err)
		if id != m.id || source != MethodFile {
			t.Fatal("a fresh signed file should replace the old upload")
		}
		scheduleOK(t, s.readUpload(ctx, center, id, source, raw))
		i, err := (Register{s.Store}).Installation(ctx, center, id)
		scheduleOK(t, err)
		if i.Items != 1 || i.ScheduleEnabled || i.NextCollectAt != nil {
			t.Fatal("file import must not enable collection")
		}
	}
}

func TestEstateSchedulingRequiresExplicitConsent(t *testing.T) {
	w := newWorld(t)
	s, ctx := w.center, t.Context()
	orch := orchestrator.NewOrchestrator(s.Log, s.Store, nil)
	scheduleOK(t, orch.RegisterTenant(ctx, center, "Center", "register-center"))
	key, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "deployment.kek"))
	scheduleOK(t, err)
	t.Cleanup(key.Destroy)
	wrappers, err := tenantseal.NewLocalWrapperRegistry(nil)
	scheduleOK(t, err)
	s.Crypto, err = tenantseal.NewAccess(s.Store, key, wrappers)
	scheduleOK(t, err)
	s.Ceiling = []string{"127.0.0.1/32"}
	m := w.join("network", "east", everyPart)
	m.doc = inventory("team", "active")
	_, err = s.Remove(ctx, center, m.id)
	scheduleOK(t, err)
	export := w.export(m)
	var calls atomic.Int64
	var fail atomic.Bool
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	scheduleOK(t, err)
	cert, err := mtls.SelfSignedServerCert([]string{"127.0.0.1"}, 24*time.Hour)
	scheduleOK(t, err)
	target := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() || r.Method != http.MethodGet || r.URL.Path != "/api/v1/estate/shares/"+m.share.ID+"/export" || r.Header.Get("Authorization") != "Bearer test-credential" {
			http.Error(rw, "refused", http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(rw).Encode(export); err != nil {
			t.Error(err)
		}
	})}
	done := make(chan struct{})
	go func() { defer close(done); _ = cert.ServeHTTPS(target, listener) }()
	t.Cleanup(func() { _ = target.Close(); <-done })
	req := RegisterRequest{
		Name: "network", BusinessUnit: "east", Card: *m.share.Card, Fingerprint: m.share.Card.Fingerprint,
		URL: "https://" + listener.Addr().String(), IntervalMinutes: 5, CAPEM: string(cert.TrustPEM),
		Egress: s.Ceiling, Token: bearer("test-credential"),
	}
	registered, err := s.Register(ctx, center, uuid.NewString(), req, true)
	secret.Wipe(req.Token)
	scheduleOK(t, err)
	id := registered.ID
	check := func(enabled bool, want int64) {
		t.Helper()
		scheduleOK(t, s.CollectDue(ctx))
		scheduleOK(t, s.ReadUploads(ctx))
		i, err := (Register{s.Store}).Installation(ctx, center, id)
		scheduleOK(t, err)
		if calls.Load() != want || i.ScheduleEnabled != enabled || (!enabled && i.NextCollectAt != nil) {
			t.Fatalf("calls=%d, enabled=%t, next=%v, want %d and enabled=%t", calls.Load(), i.ScheduleEnabled, i.NextCollectAt, want, enabled)
		}
	}
	// A past request, even with a due date, is not authority for a new run.
	scheduleOK(t, s.record(ctx, center, EventCollectRequested, InstallationRef{InstallationID: id}))
	check(false, 0)
	rebuildEstate(t, s)
	check(false, 0)

	srv, err := server.Build(ctx, server.Deps{Store: s.Store, Log: s.Log, APIOptions: []api.Option{api.WithEstate(s)}})
	scheduleOK(t, err)
	t.Cleanup(func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		scheduleOK(t, srv.Shutdown(stop))
	})
	local := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(local.Close)
	until := time.Now().UTC().Add(time.Hour)
	actor := events.ContextWithActor(ctx, events.Actor{Subject: "manager"})
	_, token, err := orch.CreateAPIToken(actor, center, "manager", []string{"*"}, &until)
	scheduleOK(t, err)
	defer secret.Wipe(token)
	observer := events.ContextWithActor(ctx, events.Actor{Subject: "observer"})
	_, readOnly, err := orch.CreateAPIToken(observer, center, "observer", []string{"estate:read"}, &until)
	scheduleOK(t, err)
	defer secret.Wipe(readOnly)
	other := uuid.NewString()
	scheduleOK(t, orch.RegisterTenant(ctx, other, "Other center", "register-other-center"))
	_, outsider, err := orch.CreateAPIToken(actor, other, "manager", []string{"*"}, &until)
	scheduleOK(t, err)
	defer secret.Wipe(outsider)
	caller := readOnly
	post := func(op, idem, body string, want int) bool {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, local.URL+"/api/v1/estate/installations/"+id+"/"+op, strings.NewReader(body))
		scheduleOK(t, err)
		r.Header.Set("Authorization", "Bearer "+secrettext.String(caller))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", idem)
		response, err := local.Client().Do(r)
		scheduleOK(t, err)
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != want {
			t.Fatalf("%s returned %d, want %d", op, response.StatusCode, want)
		}
		if want >= 400 {
			return false
		}
		var view struct {
			Enabled *bool `json:"schedule_enabled"`
		}
		scheduleOK(t, json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&view))
		if view.Enabled == nil {
			t.Fatal("schedule_enabled is missing")
		}
		return *view.Enabled
	}
	post("schedule", "no-permission", `{"enabled":true}`, 403)
	caller = outsider
	post("schedule", "wrong-tenant", `{"enabled":true}`, 404)
	caller = token
	post("schedule", "missing", "{}", 400)
	post("schedule", "null", `{"enabled":null}`, 400)
	post("schedule", "invalid", `{"enabled":"yes"}`, 400)
	check(false, 0)
	if post("collect", "one", "", 202) {
		t.Fatal("one-time collection enabled a schedule")
	}
	check(false, 1)
	w.clock = w.clock.Add(time.Hour)
	check(false, 1)
	rebuildEstate(t, s)
	check(false, 1)
	i, err := (Register{s.Store}).Installation(ctx, center, id)
	scheduleOK(t, err)
	if i.Items != 1 {
		t.Fatal("signed response never reached the inventory")
	}
	fail.Store(true)
	post("collect", "two", "", 202)
	check(false, 2)
	w.clock = w.clock.Add(time.Hour)
	check(false, 2)
	fail.Store(false)

	if !post("schedule", "on", `{"enabled":true}`, 200) {
		t.Fatal("explicit authorization did not enable collection")
	}
	// The body is part of the command, even if the actor and path did not change.
	post("schedule", "on", `{"enabled":false}`, http.StatusConflict)
	post("schedule", "on", `{ "enabled": true }`, http.StatusConflict)

	rebuildEstate(t, s)
	scheduleOK(t, s.CollectDue(ctx))
	if calls.Load() != 3 {
		t.Fatal("authorized schedule did not survive replay")
	}
	if post("schedule", "off", `{"enabled":false}`, 200) {
		t.Fatal("stop still reports a schedule")
	}
	// A stale retry must return the prior response without lifting the stop.
	post("schedule", "on", `{"enabled":true}`, 200)
	rebuildEstate(t, s)
	check(false, 3)
	uploads, err := s.Uploads(ctx, center)
	scheduleOK(t, err)
	if uploads[id].State != "held" {
		t.Fatal("stopped work must stay held")
	}
	post("schedule", "again", `{"enabled":true}`, 200)
	check(true, 4)
	// Even an identical export must wait until the next interval.
	check(true, 4)
	w.clock = w.clock.Add(6 * time.Minute)
	check(true, 5)
	post("schedule", "stop", `{"enabled":false}`, 200)
	scheduleOK(t, s.Collect(ctx, center, id))
	check(false, 5)
}

func TestEstateRejectsUnusableAddressesBeforeStoringCredentials(t *testing.T) {
	w := newWorld(t)
	s, ctx := w.center, t.Context()
	orch := orchestrator.NewOrchestrator(s.Log, s.Store, nil)
	scheduleOK(t, orch.RegisterTenant(ctx, center, "Center", "register-center"))
	key, err := kek.LoadOrCreate(filepath.Join(t.TempDir(), "deployment.kek"))
	scheduleOK(t, err)
	t.Cleanup(key.Destroy)
	wrappers, err := tenantseal.NewLocalWrapperRegistry(nil)
	scheduleOK(t, err)
	s.Crypto, err = tenantseal.NewAccess(s.Store, key, wrappers)
	scheduleOK(t, err)
	s.Ceiling = []string{"10.12.0.0/16"}
	m := w.join("site", "east", everyPart)
	_, err = s.Remove(ctx, center, m.id)
	scheduleOK(t, err)
	for _, tc := range []struct{ name, addr, grant string }{
		{"loopback", "https://127.0.0.1:8443", ""},
		{"ipv6", "https://[::1]:8443", ""},
		{"localhost", "https://localhost.:8443", ""},
		{"private", "https://10.12.0.4", ""},
		{"other_network", "https://10.12.0.4", "10.12.1.0/24"},
		{"user_info", "https://private-value@site.example.test", ""},
		{"query", "https://site.example.test?access=private-value", ""},
		{"fragment", "https://site.example.test#private-value", ""},
		{"no_host", "https:///path", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := RegisterRequest{Name: tc.name, BusinessUnit: "east", Card: *m.share.Card, Fingerprint: m.share.Card.Fingerprint, URL: tc.addr, Token: bearer("test-credential")}
			defer secret.Wipe(req.Token)
			if tc.grant != "" {
				req.Egress = []string{tc.grant}
			}
			id := uuid.NewString()
			_, err := s.Register(ctx, center, id, req, true)
			if err == nil || strings.Contains(err.Error(), "private-value") || !strings.Contains(err.Error(), "address") {
				t.Errorf("expected an actionable address refusal without echoing sensitive values")
			}
			var stored bool
			scheduleOK(t, s.Store.WithTenant(ctx, center, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM estate_credentials WHERE tenant_id = $1 AND installation_id = $2)", center, id).Scan(&stored)
			}))
			if stored {
				t.Error("stored a credential for a refused destination")
			}
		})
	}
	entries, err := (Register{s.Store}).Installations(ctx, center)
	scheduleOK(t, err)
	if len(entries) != 0 {
		t.Fatal("a rejected registration left an installation")
	}
	req := RegisterRequest{Name: "site", BusinessUnit: "east", Card: *m.share.Card, Fingerprint: m.share.Card.Fingerprint, URL: "https://10.12.0.4:8443/prefix", Egress: []string{"10.12.0.4/32"}, Token: bearer("test-credential")}
	defer secret.Wipe(req.Token)
	_, err = s.Register(ctx, center, uuid.NewString(), req, true)
	scheduleOK(t, err)
}
