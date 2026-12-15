// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/secretrender"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/store"
)

// cappedServedDynamicProvider is a preview provider with its own maximum
// lifetime, which sets its leases' hard expiry.
type cappedServedDynamicProvider struct {
	previewServedDynamicProvider
	max time.Duration
}

func (p cappedServedDynamicProvider) MaximumTTL() time.Duration { return p.max }

// A238-L5 Done-when (served): against the real lease API, renewing a lease
// brings it to expire one TTL after the renewal, never past its hard expiry.
// Two leases of 30 seconds: one from a provider whose leases live at most 40
// seconds, one from a provider allowing an hour. When a third of them is left,
// the first is renewed up to its hard expiry (not refused and replaced) and the
// second to 30 seconds after the renewal (not 30 seconds after its old expiry).
func TestServedSecretRenderRenewsALeaseToItsTTLA238L5(t *testing.T) {
	brief := &renderLeaseBackend{active: map[string]string{}, revoked: map[string]bool{}}
	steady := &renderLeaseBackend{active: map[string]string{}, revoked: map[string]bool{}}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		// The numbered-login fixture supplies JSON fields and only supports
		// creation and revocation. PostgreSQL must also acknowledge native
		// password deadlines, exercised against a real database below.
		d.DynamicSecretProviders = []dynsecret.Provider{
			cappedServedDynamicProvider{previewServedDynamicProvider{Provider: dynsecret.NewProvider("brief-db", brief),
				providerType: "render-test", roles: []string{"app"}, revision: "a238l5-brief"}, 40 * time.Second},
			cappedServedDynamicProvider{previewServedDynamicProvider{Provider: dynsecret.NewProvider("steady-db", steady),
				providerType: "render-test", roles: []string{"app"}, revision: "a238l5-steady"}, time.Hour},
		}
	})
	registerServedTenant(t, h, "A238-L5 lease renewal tenant")
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "a238l5-lease-agent", "secrets:read", "secrets:write")
	dispatcherCtx, cancelDispatcher := context.WithCancel(context.Background())
	dispatcherDone := make(chan struct{})
	go func() {
		defer close(dispatcherDone)
		h.srv.RunDispatcher(dispatcherCtx)
	}()
	t.Cleanup(func() {
		cancelDispatcher()
		<-dispatcherDone
	})
	file := filepath.Join(t.TempDir(), "db.env")
	stateDir := filepath.Join(t.TempDir(), "state")
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(operator), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := secretrender.NewHTTPClient(h.ts.URL, "", tokenFile, h.ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	r, err := secretrender.New(secretrender.Config{
		Server: h.ts.URL, TokenFile: tokenFile, Consumer: "renewal-l5/app", StateDir: stateDir,
		Templates: []secretrender.Template{{
			Name: "db", Destination: file, LeaseTTL: 30 * time.Second,
			Text: "a={{ lease \"brief-db/app\" \"password\" }} b={{ lease \"steady-db/app\" \"password\" }}\n",
		}},
	}, client, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.UseLeases(client)
	t.Cleanup(r.Close)
	leaseIDs := func() (string, string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(stateDir, "db.json")) // #nosec G304 -- the test's own temp file (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Leases map[string]struct {
				ID string `json:"id"`
			} `json:"leases"`
		}
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		return state.Leases["brief-db/app"].ID, state.Leases["steady-db/app"].ID
	}
	lease := func(id string) store.DynamicSecretLease {
		t.Helper()
		l, err := h.store.GetDynamicSecretLease(t.Context(), h.tenant, id)
		if err != nil || l.State != store.DynamicSecretLeaseActive {
			t.Fatalf("lease %s: %+v %v", id, l, err)
		}
		return l
	}
	r.Once(t.Context())
	if raw, _ := os.ReadFile(file); string(raw) != "a=lease-pw-1 b=lease-pw-1\n" { // #nosec G304 -- the test's own temp file (CWE-22)
		t.Fatalf("first file %q", raw)
	}
	briefID, steadyID := leaseIDs()
	first := lease(briefID)
	if got := first.HardExpiresAt.Sub(first.ExpiresAt); got != 10*time.Second {
		t.Fatalf("the brief lease's hard expiry is %s past its expiry, want 10s", got)
	}
	// Wait until less than a third of the 30 seconds is left.
	time.Sleep(time.Until(first.ExpiresAt.Add(-9 * time.Second)))
	at := time.Now()
	r.Once(t.Context())

	if b, s := leaseIDs(); b != briefID || s != steadyID {
		t.Fatalf("a lease was replaced: brief %s -> %s, steady %s -> %s", briefID, b, steadyID, s)
	}
	if got := lease(briefID); !got.ExpiresAt.Equal(got.HardExpiresAt) {
		t.Fatalf("the brief lease expires at %s, want its hard expiry %s", got.ExpiresAt, got.HardExpiresAt)
	}
	if left := lease(steadyID).ExpiresAt.Sub(at); left < 28*time.Second || left > 33*time.Second {
		t.Fatalf("the renewed steady lease lives %s past the renewal, want about its 30-second TTL", left)
	}
	for name, b := range map[string]*renderLeaseBackend{"brief": brief, "steady": steady} {
		b.mu.Lock()
		events := strings.Join(b.events, ",")
		b.mu.Unlock()
		if events != "create login-1" {
			t.Fatalf("the %s database saw %q; want its one login kept", name, events)
		}
	}
	if raw, _ := os.ReadFile(file); string(raw) != "a=lease-pw-1 b=lease-pw-1\n" { // #nosec G304 -- the test's own temp file (CWE-22)
		t.Fatalf("file after the renewals %q", raw)
	}
	t.Log("A238L5_RENEWED_TO_TTL")
	// Served tests share a tenant: revoke the leases while their providers are here.
	revokeServedRenderLease(t, client, brief, briefID, "login-1")
	revokeServedRenderLease(t, client, steady, steadyID, "login-1")
}

// PostgreSQL returns a connection URI. Exercise the same two limits through
// the renderer, the durable renewal command and a separate TLS database.
func TestServedSecretRenderRenewsPostgresLeasesInPlace(t *testing.T) {
	pg, stop := startPAMPostgres(t)
	defer stop()
	seedPAMPostgresTable(t, pg)
	ref, root := pamPostgresAdminFileRef(t, pg), pamPostgresCARoot(t, pg)
	ca, err := os.ReadFile(filepath.Join(root, "root.crt")) // #nosec G304 -- fixture CA from the test-owned database (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	transport := &dynsecret.DatabaseTransport{Dialer: netsec.NewDatabaseDialer(netsec.DatabaseDialOptions{OperatorFile: true}), CAPEM: ca}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableSecretsAPI = true
		resolver := integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
		provider := func(id string, limit time.Duration) dynsecret.Provider {
			cfg := config.DynamicSecretProviderConfig{
				TenantID: servedTestTenant, ID: id, Type: "postgresql", AdminDSNRef: ref, DatabaseCAFileRoot: root,
				Database: "postgres", Schema: "public", UsernamePrefix: "trstctl", AllowedRoles: []string{"readonly"}, MaxTTL: limit.String(),
			}
			return newConfiguredDynamicProvider(cfg, map[string]bool{"readonly": true}, limit, resolver, nil)
		}
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider("brief-db", 40*time.Second), provider("steady-db", time.Hour)}}
	})
	startServedExternalCADispatcher(t, h)
	operator := seedScopedTokenSubject(t, h.store, h.tenant, "pg-renewal-agent", "secrets:read", "secrets:write")
	dir := t.TempDir()
	tokenFile, file, stateDir := filepath.Join(dir, "token"), filepath.Join(dir, "db.env"), filepath.Join(dir, "state")
	if err := os.WriteFile(tokenFile, []byte(operator), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := secretrender.NewHTTPClient(h.ts.URL, "", tokenFile, h.ts.Client())
	if err != nil {
		t.Fatal(err)
	}
	r, err := secretrender.New(secretrender.Config{
		Server: h.ts.URL, TokenFile: tokenFile, Consumer: "renewal-pg/app", StateDir: stateDir,
		Templates: []secretrender.Template{{
			Name: "db", Destination: file, LeaseTTL: 30 * time.Second,
			Text: "{{ lease \"brief-db/readonly\" }}\n{{ lease \"steady-db/readonly\" }}",
		}},
	}, client, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.UseLeases(client)
	ctx := t.Context()
	readFile := func() []byte {
		t.Helper()
		raw, err := os.ReadFile(file) // #nosec G304 -- the renderer's private temporary file (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	check := func(content []byte) [2]store.DynamicSecretLease {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(stateDir, "db.json")) // #nosec G304 -- the renderer's private state (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		var state struct {
			Leases map[string]struct {
				ID        string    `json:"id"`
				ExpiresAt time.Time `json:"expires_at"`
			} `json:"leases"`
		}
		if json.Unmarshal(raw, &state) != nil || len(state.Leases) != 2 {
			t.Fatal("want two saved leases")
		}
		lines := bytes.Split(content, []byte("\n"))
		if len(lines) != 2 {
			t.Fatal("want two rendered connections")
		}
		var leases [2]store.DynamicSecretLease
		for i, name := range []string{"brief-db", "steady-db"} {
			st := state.Leases[name+"/readonly"]
			l, err := h.store.GetDynamicSecretLease(ctx, h.tenant, st.ID)
			if err != nil || l.Provider != name || l.State != store.DynamicSecretLeaseActive || !l.ExpiresAt.Equal(st.ExpiresAt) {
				t.Fatalf("%s renderer and server disagree on the active lease", name)
			}
			if !pamPostgresRoleValidUntil(t, pg, l.BackendRef).Equal(l.ExpiresAt) {
				t.Fatalf("%s password deadline differs", name)
			}
			conn, err := dynsecret.OpenPostgresCredential(ctx, lines[i], transport)
			if err != nil {
				t.Fatalf("%s rendered connection failed", name)
			}
			var user string
			var count int
			err = conn.QueryRow(ctx, "SELECT current_user, count(*) FROM public.pam_smoke").Scan(&user, &count)
			_ = conn.Close(ctx)
			if err != nil || user != l.BackendRef || count != 1 {
				t.Fatalf("%s could not read the sample as the leased role", name)
			}
			leases[i] = l
		}
		return leases
	}
	r.Once(ctx)
	original := readFile()
	defer secret.Wipe(original)
	before := check(original)
	if before[0].HardExpiresAt.Sub(before[0].ExpiresAt) != 10*time.Second {
		t.Fatal("brief lease must have ten seconds of headroom")
	}
	time.Sleep(time.Until(before[0].ExpiresAt.Add(-9 * time.Second)))
	at := time.Now()
	r.Once(ctx)
	current := readFile()
	defer secret.Wipe(current)
	if !bytes.Equal(current, original) {
		t.Fatal("renewal changed the rendered connections")
	}
	after := check(current)
	for i, l := range after {
		if l.ID != before[i].ID || l.BackendRef != before[i].BackendRef || !l.HardExpiresAt.Equal(before[i].HardExpiresAt) || !l.ExpiresAt.After(before[i].ExpiresAt) {
			t.Fatalf("%s did not renew its original lease in place", l.Provider)
		}
	}
	if !after[0].ExpiresAt.Equal(after[0].HardExpiresAt) {
		t.Fatal("brief password must reach its original maximum")
	}
	if left := after[1].ExpiresAt.Sub(at); left < 28*time.Second || left > 33*time.Second {
		t.Fatalf("steady password lifetime after renewal was %s", left)
	}
	for _, l := range after {
		if err := client.RevokeLease(ctx, l.ID, l.ID+"/test-cleanup"); err != nil {
			t.Fatal(err)
		}
		until := time.Now().Add(20 * time.Second)
		for time.Now().Before(until) && pamPostgresRoleExists(t, pg, l.BackendRef) {
			time.Sleep(100 * time.Millisecond)
		}
		if pamPostgresRoleExists(t, pg, l.BackendRef) {
			t.Fatalf("%s role survived revocation", l.Provider)
		}
	}
}
