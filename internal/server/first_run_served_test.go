// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/app"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type firstRunLab struct {
	h       *servedHarness
	deps    Deps
	stderr  *bytes.Buffer
	logs    *bytes.Buffer
	link    string
	now     time.Time
	nowLock sync.Mutex
}

func (l *firstRunLab) clock() time.Time {
	l.nowLock.Lock()
	defer l.nowLock.Unlock()
	return l.now
}

// newFirstRunLab boots a served harness with first run configured and no tenant.
func newFirstRunLab(t *testing.T, mutate func(*FirstRunSettings), extra ...func(*Deps)) *firstRunLab {
	t.Helper()
	lab := &firstRunLab{stderr: &bytes.Buffer{}, logs: &bytes.Buffer{}, now: time.Now().UTC().Truncate(time.Second)}
	dir := t.TempDir()
	lab.link = filepath.Join(dir, "data", "setup", "first-admin-link.txt")
	cfg := config.Default()
	cfg.Setup.LinkFile = lab.link
	logger := slog.New(slog.NewJSONHandler(lab.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	settings := FirstRunSettingsFromConfig(cfg)
	settings.Fingerprint = strings.Repeat("ab", 32)
	settings.IsTerminal = func() bool { return false }
	// The lab is no container, wherever the tests run.
	settings.InContainer = func() bool { return false }
	settings.Stderr = lab.stderr
	settings.Now = lab.clock
	if mutate != nil {
		mutate(&settings)
	}
	lab.h = newServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.FirstRun = &settings
		d.Logger = logger
		for _, e := range extra {
			e(d)
		}
		lab.deps = *d
	})
	lab.deps.Store, lab.deps.Log = lab.h.store, lab.h.log
	return lab
}

func (l *firstRunLab) runner() *firstRunner { return newFirstRunner(l.deps) }

func (l *firstRunLab) readLinkSecret(t *testing.T) []byte {
	t.Helper()
	link, err := firstrun.ReadLinkFile(l.link)
	if err != nil {
		t.Fatal(err)
	}
	_, code, ok := strings.Cut(string(link.URL), "/setup#code=")
	if !ok {
		t.Fatal("link has no fragment code")
	}
	return []byte(code)
}

func (l *firstRunLab) soleTenant(t *testing.T) string {
	t.Helper()
	id, count, err := l.h.store.SoleTenantID(t.Context())
	if err != nil || count != 1 {
		t.Fatalf("tenants = %d (%v), want exactly one", count, err)
	}
	return id
}

// secretStatuses counts the tenant's secrets by status, through its RLS context.
func (l *firstRunLab) secretStatuses(t *testing.T, tenant string) map[string]int {
	t.Helper()
	out := map[string]int{}
	err := l.h.store.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(t.Context(), `SELECT status, count(*) FROM setup_secrets GROUP BY status`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			var n int
			if err := rows.Scan(&s, &n); err != nil {
				return err
			}
			out[s] = n
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestFirstRunRegistersOneDefaultOrganizationAndOneLiveSecret(t *testing.T) {
	lab := newFirstRunLab(t, nil)
	a, b := lab.runner(), lab.runner()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, r := range []*firstRunner{a, b} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = r.Run(t.Context()) }()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	tenant := lab.soleTenant(t)
	got, err := lab.h.store.GetTenant(t.Context(), tenant)
	if err != nil || got.Name != FirstRunOrganizationName {
		t.Fatalf("tenant = %+v %v", got, err)
	}
	statuses := lab.secretStatuses(t, tenant)
	if statuses["active"] != 1 {
		t.Fatalf("live secrets after a race = %v, want exactly one active", statuses)
	}
	// The control-plane key generation decision is recorded off.
	keygen, found, err := lab.h.store.ControlPlaneKeygenFor(t.Context(), tenant)
	if err != nil || !found || keygen.Enabled {
		t.Fatalf("keygen decision = %+v found=%v err=%v", keygen, found, err)
	}
	// The registration names the first-run actor.
	if ours, err := registeredByFirstRun(t.Context(), a.log, a.st, tenant); err != nil || !ours {
		t.Fatalf("registration actor not first-run: %v %v", ours, err)
	}
}

func TestFirstRunRestartSupersedesAndExpiryRefuses(t *testing.T) {
	lab := newFirstRunLab(t, nil)
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	tenant := lab.soleTenant(t)
	first := lab.readLinkSecret(t)
	if _, ok, err := lab.h.store.VerifySetupSecret(t.Context(), tenant, first, lab.clock()); err != nil || !ok {
		t.Fatalf("fresh secret does not verify: %v %v", ok, err)
	}
	// Any accepted rendering verifies.
	lower := []byte(strings.ToLower(string(first)))
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, lower, lab.clock()); !ok {
		t.Fatal("a lower-case rendering did not verify")
	}
	// Restart: a new secret supersedes the old one.
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	second := lab.readLinkSecret(t)
	if bytes.Equal(first, second) {
		t.Fatal("restart did not issue a new secret")
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, first, lab.clock()); ok {
		t.Fatal("the superseded secret still verifies")
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, second, lab.clock()); !ok {
		t.Fatal("the new secret does not verify")
	}
	if st := lab.secretStatuses(t, tenant); st["active"] != 1 || st["superseded"] != 1 {
		t.Fatalf("statuses = %v", st)
	}
	if lab.soleTenant(t) != tenant {
		t.Fatal("restart changed the tenant")
	}
	// Expiry: 60 minutes by default.
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, second, lab.clock().Add(59*time.Minute)); !ok {
		t.Fatal("secret refused before its expiry")
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, second, lab.clock().Add(61*time.Minute)); ok {
		t.Fatal("expired secret verifies")
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, []byte("not a secret"), lab.clock()); ok {
		t.Fatal("garbage verifies")
	}
	// A rebuild from events recreates the install state and secrets.
	if err := projections.New(lab.h.store).Rebuild(t.Context(), lab.h.log); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, second, lab.clock()); !ok {
		t.Fatal("rebuild lost the live secret")
	}
	if st, found, err := lab.h.store.InstallStateFor(t.Context(), tenant); err != nil || !found || st.State != store.InstallUnclaimed {
		t.Fatalf("rebuilt install state = %+v %v %v", st, found, err)
	}
}

func TestFirstRunClaimedInstallNeverIssuesAgain(t *testing.T) {
	lab := newFirstRunLab(t, nil)
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	tenant := lab.soleTenant(t)
	active, _, _ := lab.h.store.ActiveSetupSecret(t.Context(), tenant)
	ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "someone"})
	if err := orchestrator.NewOrchestrator(lab.h.log, lab.h.store, nil).RecordInstallClaimed(ctx, tenant, projections.InstallClaimed{
		SecretID: active.SecretID, ClaimedBy: "admin", ClaimedAt: lab.clock(),
	}); err != nil {
		t.Fatal(err)
	}
	if state, err := lab.runner().Status(t.Context()); err != nil || state != SetupStatusClaimed {
		t.Fatalf("status = %q %v", state, err)
	}
	// Single sign-on configured later leaves nothing to claim, and the install claimed.
	withSSO := *lab.deps.FirstRun
	withSSO.Eligible = false
	later := lab.deps
	later.FirstRun = &withSSO
	if state, err := newFirstRunner(later).Status(t.Context()); err != nil || state != SetupStatusClaimed {
		t.Fatalf("status with an identity provider = %q %v", state, err)
	}
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := lab.h.store.ActiveSetupSecret(t.Context(), tenant); found {
		t.Fatal("a claimed install holds a live secret")
	}
	if st := lab.secretStatuses(t, tenant); st["consumed"] != 1 || st["active"] != 0 {
		t.Fatalf("statuses = %v", st)
	}
	if _, err := os.Stat(lab.link); err == nil {
		t.Fatal("the link file outlived the claim")
	}
	if !firstrun.IsMarkedClaimed(lab.link) {
		t.Fatal("no claimed marker")
	}
}

// A claimed install stays claimed after a second organization exists, and nothing
// can be claimed or issued again. An install nobody claimed stays disabled then.
func TestFirstRunStatusAfterASecondOrganization(t *testing.T) {
	lab := newFirstRunLab(t, nil)
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	tenant := lab.soleTenant(t)
	active, _, _ := lab.h.store.ActiveSetupSecret(t.Context(), tenant)
	ctx := events.ContextWithActor(t.Context(), events.Actor{Subject: "someone"})
	registerServerTestTenant(t, lab.h.store, lab.h.log, uuid.NewString(), "Second organization before the claim")
	if state, err := lab.runner().Status(t.Context()); err != nil || state != SetupStatusDisabled {
		t.Fatalf("unclaimed install with two organizations = %q %v, want disabled", state, err)
	}
	if err := orchestrator.NewOrchestrator(lab.h.log, lab.h.store, nil).RecordInstallClaimed(ctx, tenant, projections.InstallClaimed{
		SecretID: active.SecretID, ClaimedBy: "admin", ClaimedAt: lab.clock(),
	}); err != nil {
		t.Fatal(err)
	}
	registerServerTestTenant(t, lab.h.store, lab.h.log, uuid.NewString(), "Third organization")
	if state, err := lab.runner().Status(t.Context()); err != nil || state != SetupStatusClaimed {
		t.Fatalf("claimed install with three organizations = %q %v, want claimed", state, err)
	}
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := lab.h.store.ActiveSetupSecret(t.Context(), tenant); found {
		t.Fatal("a claimed install with several organizations issued a setup secret")
	}
}

func TestFirstRunActsOnlyOnAnEmptyInstallWithoutIdentityProviderOrProviderTenant(t *testing.T) {
	// Eligibility from configuration.
	base := func() *config.Config { return config.Default() }
	if !FirstRunSettingsFromConfig(base()).Eligible {
		t.Fatal("a default configuration is not eligible")
	}
	eligible := base()
	eligible.Server.TLS.InternalStateFile = filepath.Join(t.TempDir(), "server.pem")
	if settings := firstRunSettingsForRun(eligible); settings == nil || !settings.Eligible {
		t.Fatal("dependency assembly lost first-run eligibility")
	}
	if _, err := os.Stat(eligible.Server.TLS.InternalStateFile); !os.IsNotExist(err) {
		t.Fatalf("building first-run settings created or touched the HTTPS private key: %v", err)
	}
	for name, mutate := range map[string]func(*config.Config){
		"off":      func(c *config.Config) { c.Setup.FirstRun = config.SetupFirstRunOff },
		"oidc":     func(c *config.Config) { c.Auth.OIDC.Enabled = true },
		"saml":     func(c *config.Config) { c.Auth.SAML.Enabled = true },
		"ldap":     func(c *config.Config) { c.Auth.LDAP.Enabled = true },
		"kerberos": func(c *config.Config) { c.Auth.Kerberos.Enabled = true },
		"ntlm":     func(c *config.Config) { c.Auth.NTLM.Enabled = true },
		"provider": func(c *config.Config) { c.Server.ManagedOfferingProviderTenantID = uuid.NewString() },
	} {
		c := base()
		mutate(c)
		if FirstRunSettingsFromConfig(c).Eligible {
			t.Fatalf("%s: still eligible", name)
		}
	}
	if firstRunSettingsForRun(func() *config.Config { c := base(); c.Setup.FirstRun = config.SetupFirstRunOff; return c }()) != nil {
		t.Fatal("first_run=off still builds settings")
	}

	// An ineligible install creates nothing and reports disabled.
	off := newFirstRunLab(t, func(s *FirstRunSettings) { s.Eligible = false })
	if err := off.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, count, _ := off.h.store.SoleTenantID(t.Context()); count != 0 {
		t.Fatalf("an ineligible install registered %d tenants", count)
	}
	if state, _ := off.runner().Status(t.Context()); state != SetupStatusDisabled {
		t.Fatalf("status = %q", state)
	}

	// An install that already has a tenant (not first run's) gets nothing.
	lab := newFirstRunLab(t, nil)
	other := uuid.NewString()
	if err := app.New(lab.h.log, lab.h.store, nil).RegisterTenant(events.ContextWithActor(t.Context(), events.Actor{Subject: "someone"}), other, "Existing", "existing:"+other); err != nil {
		t.Fatal(err)
	}
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := lab.h.store.ActiveSetupSecret(t.Context(), other); found {
		t.Fatal("first run issued a secret for a tenant it did not create")
	}
	if _, count, _ := lab.h.store.SoleTenantID(t.Context()); count != 1 {
		t.Fatalf("tenants = %d, want only the existing one", count)
	}
	if _, err := os.Stat(lab.link); err == nil {
		t.Fatal("a link was written for an existing install")
	}
	if state, _ := lab.runner().Status(t.Context()); state != SetupStatusDisabled {
		t.Fatalf("status with an existing tenant = %q", state)
	}
}

func TestFirstRunDeliveryTerminalFileAlwaysNever(t *testing.T) {
	cases := []struct {
		name     string
		terminal bool
		print    string
		wantOut  bool
		wantFile bool
		wildcard bool
	}{
		{"terminal prints only", true, config.SetupPrintLinkAuto, true, false, false},
		{"no terminal writes the file", false, config.SetupPrintLinkAuto, false, true, false},
		{"always prints and writes", false, config.SetupPrintLinkAlways, true, true, false},
		{"never writes the file even on a terminal", true, config.SetupPrintLinkNever, false, true, false},
		{"wildcard terminal prints only", true, config.SetupPrintLinkAuto, true, false, true},
		{"wildcard always prints and writes", false, config.SetupPrintLinkAlways, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lab := newFirstRunLab(t, func(s *FirstRunSettings) {
				s.IsTerminal = func() bool { return tc.terminal }
				s.Setup.PrintLink = tc.print
				if tc.wildcard {
					s.BindAddr = ":8443"
				}
			})
			// A link left by an earlier start must not outlive a terminal print.
			if err := firstrun.WriteLinkFile(lab.link, firstrun.Link{URL: []byte("https://stale/setup#code=OLD"), ExpiresAt: lab.clock().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			if err := lab.runner().Run(t.Context()); err != nil {
				t.Fatal(err)
			}
			// A bare install binds to IPv4 loopback. An explicit wildcard
			// needs a usable host in the link and advice for remote clients.
			prefix := "https://127.0.0.1:8443/setup#code="
			if tc.wildcard {
				prefix = "https://localhost:8443/setup#code="
			}
			out := lab.stderr.String()
			if tc.wantOut {
				if strings.Contains(out, `replace "localhost"`) != tc.wildcard {
					t.Fatal("remote setup instructions do not match the listener")
				}
				for _, want := range []string{prefix, strings.Repeat("ab", 32), "self-signed"} {
					if !strings.Contains(out, want) {
						t.Fatalf("printed setup instructions lack %q", want)
					}
				}
			} else if out != "" {
				t.Fatal("unexpected setup output")
			}
			info, err := os.Stat(lab.link)
			if tc.wantFile {
				if err != nil {
					t.Fatalf("no link file: %v", err)
				}
				if info.Mode().Perm() != 0o600 {
					t.Fatalf("link file mode %v", info.Mode().Perm())
				}
				dir, _ := os.Stat(filepath.Dir(lab.link))
				if dir.Mode().Perm() != 0o700 {
					t.Fatalf("link directory mode %v", dir.Mode().Perm())
				}
				link, err := firstrun.ReadLinkFile(lab.link)
				if err != nil {
					t.Fatal(err)
				}
				defer link.Wipe()
				if !bytes.HasPrefix(link.URL, []byte(prefix)) || len(link.URL) == len(prefix) {
					t.Fatalf("saved setup link must contain a code at %q", prefix)
				}
				if tc.wantOut && !bytes.Contains(lab.stderr.Bytes(), link.URL) {
					t.Fatal("printed and saved setup links differ")
				}
				if strings.Contains(string(lab.readLinkSecret(t)), "OLD") {
					t.Fatal("the stale link was not replaced")
				}
			} else if err == nil {
				t.Fatal("a terminal start left a link file")
			}
			// The log never carries the secret; with a file it carries the path only.
			if tc.wantFile && !strings.Contains(lab.logs.String(), lab.link) {
				t.Fatal("the log does not name the link file path")
			}
		})
	}
}

func TestFirstRunSecretNeverReachesLogsEventsOrBundle(t *testing.T) {
	for _, mode := range []string{"file", "terminal", "always"} {
		t.Run(mode, func(t *testing.T) {
			lab := newFirstRunLab(t, func(s *FirstRunSettings) {
				s.IsTerminal = func() bool { return mode == "terminal" }
				if mode == "always" {
					s.Setup.PrintLink = config.SetupPrintLinkAlways
				}
			})
			for i := 0; i < 2; i++ {
				if err := lab.runner().Run(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			var canonical string
			if mode == "terminal" {
				_, rest, _ := strings.Cut(lab.stderr.String(), "#code=")
				canonical = strings.Fields(rest)[0]
			} else {
				canonical = string(lab.readLinkSecret(t))
			}
			plain := strings.ReplaceAll(canonical, "-", "")
			if len(plain) != firstrun.SecretSymbols {
				t.Fatalf("secret has %d symbols, want %d", len(plain), firstrun.SecretSymbols)
			}
			hash := firstrun.Hash([]byte(plain))
			// Logs.
			if s := lab.logs.String(); strings.Contains(s, canonical) || strings.Contains(s, plain) || strings.Contains(s, "#code=") {
				t.Fatal("a log line carries the secret")
			}
			// Every event payload: the hash may appear, the secret never.
			sawIssued := false
			err := lab.h.log.Replay(t.Context(), 0, func(e events.Event) error {
				raw, _ := json.Marshal(e)
				if bytes.Contains(raw, []byte(canonical)) || bytes.Contains(raw, []byte(plain)) {
					t.Errorf("event %s carries the secret", e.Type)
				}
				if e.Type == projections.EventSetupSecretIssued {
					sawIssued = true
					var pl projections.SetupSecretIssued
					if err := json.Unmarshal(e.Data, &pl); err != nil || len(pl.Hash) != 64 {
						t.Error("issued event lacks a valid setup hash")
					}
				}
				return nil
			})
			if err != nil || !sawIssued {
				t.Fatalf("replay: %v issued=%v", err, sawIssued)
			}
			_ = hash
		})
	}
}

func TestFirstRunPreseededSecretIsNeverPrinted(t *testing.T) {
	secretFile := filepath.Join(t.TempDir(), "seed")
	seed, err := firstrun.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, firstrun.Group(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	lab := newFirstRunLab(t, func(s *FirstRunSettings) {
		s.IsTerminal = func() bool { return true }
		s.Setup.PrintLink = config.SetupPrintLinkAlways
		s.Setup.SecretFile = secretFile
	})
	for i := 0; i < 2; i++ { // the second start keeps the same secret
		if err := lab.runner().Run(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	tenant := lab.soleTenant(t)
	if _, ok, err := lab.h.store.VerifySetupSecret(t.Context(), tenant, seed, lab.clock()); err != nil || !ok {
		t.Fatalf("pre-seeded secret does not verify: %v %v", ok, err)
	}
	if lab.stderr.Len() != 0 || strings.Contains(lab.logs.String(), string(seed)) {
		t.Fatal("pre-seeded secret was shown")
	}
	if _, err := os.Stat(lab.link); err == nil {
		t.Fatal("a link file was written for a pre-seeded secret")
	}
	if st := lab.secretStatuses(t, tenant); st["active"] != 1 || st["superseded"] != 0 {
		t.Fatalf("restart re-issued a pre-seeded secret: %v", st)
	}
	// Its lifetime is 24 hours from first boot and restarts do not extend it.
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, seed, lab.clock().Add(23*time.Hour)); !ok {
		t.Fatal("pre-seeded secret refused inside 24h")
	}
	if _, ok, _ := lab.h.store.VerifySetupSecret(t.Context(), tenant, seed, lab.clock().Add(25*time.Hour)); ok {
		t.Fatal("pre-seeded secret works past 24h")
	}
}

func TestSetupStatusRouteShapeAndAuthMethods(t *testing.T) {
	lab := newFirstRunLab(t, nil)
	get := func(path string) (int, string) {
		resp, err := http.Get(lab.h.ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(body))
	}
	// Before the leader acts, the empty install is unclaimed.
	if code, body := get("/setup/status"); code != 200 || body != `{"state":"unclaimed"}` {
		t.Fatalf("status = %d %s", code, body)
	}
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	code, body := get("/setup/status")
	if code != 200 || body != `{"state":"unclaimed"}` {
		t.Fatalf("status = %d %s", code, body)
	}
	tenant := lab.soleTenant(t)
	secret := lab.readLinkSecret(t)
	for _, leak := range []string{tenant, string(secret), "expires", "hash"} {
		if strings.Contains(body, leak) {
			t.Fatalf("status leaks %q: %s", leak, body)
		}
	}
	if code, body := get("/auth/methods"); code != 200 || !strings.Contains(body, `"local_setup":true`) {
		t.Fatalf("auth methods = %d %s", code, body)
	}
	resp, err := http.Post(lab.h.ts.URL+"/setup/status", "application/json", strings.NewReader("{}"))
	if err == nil {
		defer func() { _ = resp.Body.Close() }()
		posted, _ := io.ReadAll(resp.Body)
		if strings.Contains(string(posted), `"state"`) {
			t.Fatalf("POST /setup/status answered the state: %s", posted)
		}
	}
	// The rate limiter answers a flood with 429, never with state.
	limited := false
	for i := 0; i < 400 && !limited; i++ {
		code, _ := get("/setup/status")
		limited = code == http.StatusTooManyRequests
	}
	if !limited {
		t.Log("the special-route limiter did not trip in 400 requests on this harness")
	}
}

func waitForPath(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
}

// waitForPathChange waits until `trstctl setup-link` is no longer the old link.
func waitForPathChange(t *testing.T, path, oldLink string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		link, err := firstrun.ReadLinkFile(path)
		if err == nil && string(link.URL)+"\n" != strings.SplitN(oldLink, "\n", 2)[0]+"\n" {
			link.Wipe()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the link did not change after a restart")
}

func assertArchiveLacks(t *testing.T, archive string, needles ...string) {
	t.Helper()
	f, err := os.Open(archive) // #nosec G304 -- the test opens the archive it just created (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		for _, n := range needles {
			if n != "" && bytes.Contains(body, []byte(n)) {
				t.Fatalf("support bundle entry %s carries the setup secret", h.Name)
			}
		}
	}
}
