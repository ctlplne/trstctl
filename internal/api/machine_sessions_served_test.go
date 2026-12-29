// SPDX-License-Identifier: BUSL-1.1

package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	embeddedpostgres "trstctl.com/trstctl/third_party/embedded-postgres"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

/* C-S3 (07-closeout plan, DA-02) served proof against real PostgreSQL (RLS)
 * and a real embedded JetStream event log: login issues a ledger event, the
 * ledger lists it, revocation is an idempotent event-sourced mutation, and the
 * per-tenant method overlay is enforced at the login exchange itself. */

const (
	msTenantA = "11111111-1111-1111-1111-111111111111"
	msTenantB = "22222222-2222-2222-2222-222222222222"
)

func startMachineSessionPostgres(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	dir, err := os.MkdirTemp("", "trstctl-ms-pg-*")
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	runtime := filepath.Join(dir, "runtime")
	data := filepath.Join(dir, "data")
	for _, path := range []string{bin, runtime, data} {
		if err := os.MkdirAll(path, 0o755); err != nil { // #nosec G301 -- fixture tree in a test tempdir; the mode is part of the fixture (CWE-276)
			t.Fatal(err)
		}
	}
	db := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Ephemeral().
		Version(embeddedpostgres.V16).
		Username("postgres").Password("postgres").Database("postgres").
		Port(uint32(port)).RuntimePath(runtime).DataPath(data).BinariesPath(bin)) // #nosec G115 -- bounded fixture/corpus value packing inside a test (CWE-190)
	if err := db.Start(); err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintln(os.Stderr, "embedded postgres start:", err)
		t.Skip("embedded postgres unavailable")
	}
	return fmt.Sprintf("postgres://postgres:postgres@localhost:%d/postgres?sslmode=disable", port), func() {
		_ = db.Stop()
		_ = os.RemoveAll(dir)
	}
}

type machineSessionHarness struct {
	handler http.Handler
	token   authmethod.TokenMethod
	loginID int
	store   *store.Store
	log     *events.Log
}

type heldMachineAuthMethod struct {
	entered chan<- struct{}
	release <-chan struct{}
}

func (m heldMachineAuthMethod) Name() string { return "held" }

func (m heldMachineAuthMethod) Authenticate(ctx context.Context, _ []byte) (string, []string, error) {
	close(m.entered)
	select {
	case <-m.release:
		return "racing-workload", []string{"secrets:read"}, nil
	case <-ctx.Done():
		return "", nil, ctx.Err()
	}
}

func newMachineSessionHarness(t *testing.T) *machineSessionHarness {
	return newMachineSessionHarnessWithScopes(t, []string{"secrets:read"})
}

func newMachineSessionHarnessWithScopes(t *testing.T, grantedScopes []string) *machineSessionHarness {
	t.Helper()
	ctx := context.Background()

	dsn, stopPG := startMachineSessionPostgres(t)
	t.Cleanup(stopPG)
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(st.Close)
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	log, err := eventstest.OpenFixture(ctx, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatalf("open embedded event log: %v", err)
	}
	t.Cleanup(func() { _ = log.Close() })

	authSecret := []byte("served-machine-auth-secret")
	orch := orchestrator.NewOrchestrator(log, st, nil)
	handler := api.New(st, orchestrator.NewMemoryIdempotency(), orch,
		api.WithInsecureHeaderResolver(),
		api.WithEventLog(log),
		api.WithSecrets(api.SecretsBackend{
			Store:             st,
			AuthSecret:        authSecret,
			AuthTokenTenantID: msTenantA,
			AuthTokenScopes:   append([]string(nil), grantedScopes...),
			SessionTTL:        time.Hour,
			CommandMAC: func(domain, material []byte) ([]byte, error) {
				message := make([]byte, 0, len(domain)+1+len(material))
				message = append(message, domain...)
				message = append(message, 0)
				message = append(message, material...)
				return crypto.HMACSHA256(authSecret, message), nil
			},
		}),
	)
	return &machineSessionHarness{
		handler: handler,
		store:   st,
		log:     log,
		token: authmethod.TokenMethod{
			Secret: authSecret, TenantID: msTenantA, DefaultScopes: append([]string(nil), grantedScopes...),
		},
	}
}

// A retained disable event must deny new bearer minting even while its SQL
// overlay projection is stale. The fault is scoped to this tenant and method.
func TestMachineAuthMethodDisableDeniesLoginDuringProjectionGap(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-auth disable fault needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	if status, _ := h.login(t, "before-disable"); status != http.StatusOK {
		t.Fatalf("baseline machine login = %d", status)
	}
	before := len(listSessions(t, h, msTenantA))

	const trigger = "qa_machine_method_disable_projection_fail"
	const function = "qa_machine_method_disable_projection_fail_fn"
	clearFault := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := h.store.SystemPool().Exec(ctx,
			"DROP TRIGGER IF EXISTS "+trigger+" ON machine_auth_method_overrides; DROP FUNCTION IF EXISTS "+function+"()"); err != nil {
			t.Errorf("clear owned method-disable projection fault: %v", err)
		}
	}
	t.Cleanup(clearFault)
	_, err := h.store.SystemPool().Exec(t.Context(), fmt.Sprintf(`
		CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = '%s'::uuid AND NEW.method_name = 'token' AND NEW.disabled THEN
				RAISE EXCEPTION 'owned machine-auth method disable projection fault';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %s BEFORE INSERT OR UPDATE ON machine_auth_method_overrides
		FOR EACH ROW EXECUTE FUNCTION %s()`, function, msTenantA, trigger, function))
	if err != nil {
		t.Fatalf("install owned method-disable projection fault: %v", err)
	}

	path := "/api/v1/secrets/auth-methods/token/disable"
	if status, _ := h.do(t, http.MethodPost, path, msTenantA, "machine-method-gap-disable-1", nil); status != http.StatusInternalServerError {
		t.Fatalf("injected projection fault returned %d, want retryable 500", status)
	}
	retained := 0
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == msTenantA && event.Type == projections.EventMachineAuthMethodDisabled {
			retained++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if retained != 1 {
		t.Fatalf("retained disable events=%d, want 1", retained)
	}
	var projectedDisabled bool
	err = h.store.SystemPool().QueryRow(t.Context(),
		`SELECT EXISTS (SELECT 1 FROM machine_auth_method_overrides
		  WHERE tenant_id = $1 AND method_name = 'token' AND disabled)`, msTenantA).Scan(&projectedDisabled)
	if err != nil || projectedDisabled {
		t.Fatalf("injected fault did not leave read-model SQL stale: disabled=%v err=%v", projectedDisabled, err)
	}
	disabled, err := h.store.DisabledMachineAuthMethods(t.Context(), msTenantA)
	if err != nil || !disabled["token"] {
		t.Fatalf("pending command did not fence the method: disabled=%v err=%v", disabled, err)
	}
	if status, _ := h.login(t, "after-retained-disable"); status != http.StatusUnauthorized {
		t.Fatalf("new machine login after retained disable = %d, want 401 before projection", status)
	}
	if got := len(listSessions(t, h, msTenantA)); got != before {
		t.Fatalf("new sessions after retained disable=%d, want %d", got, before)
	}
	if status, body := h.do(t, http.MethodPost,
		"/api/v1/secrets/auth-methods/token/enable", msTenantA,
		"machine-method-gap-enable-1", nil); status != http.StatusConflict ||
		!strings.Contains(string(body), "prior machine-auth method change is pending") {
		t.Fatalf("opposite enable while disable pending = %d; body=%s, want actionable 409", status, body)
	}
	clearFault()
	if status, body := h.do(t, http.MethodPost, path, msTenantA,
		"machine-method-gap-disable-1", nil); status != http.StatusOK {
		t.Fatalf("same-key disable recovery = %d; body=%s", status, body)
	}
	if status, _ := h.login(t, "after-disable-recovery"); status != http.StatusUnauthorized {
		t.Fatalf("login after disable recovery = %d, want 401", status)
	}
	if status, body := h.do(t, http.MethodPost,
		"/api/v1/secrets/auth-methods/token/enable", msTenantA,
		"machine-method-gap-enable-2", nil); status != http.StatusOK {
		t.Fatalf("enable after recovered disable = %d; body=%s", status, body)
	}
	if status, _ := h.login(t, "after-recovered-enable"); status != http.StatusOK {
		t.Fatalf("login after enable = %d, want 200", status)
	}
	pending, err := h.store.ListPendingMachineAuthMethodCommands(t.Context(), msTenantA, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending commands after recovery=%v err=%v", pending, err)
	}
}

func TestMachineAuthMethodReplayUsesSourceSequenceAcrossFutureLegacyTime(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-auth replay test needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	payload, err := json.Marshal(projections.MachineAuthMethodOverride{Name: "token", UpdatedBy: "legacy-operator"})
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := h.log.Append(t.Context(), events.Event{
		Type: projections.EventMachineAuthMethodDisabled, TenantID: msTenantA,
		Time: time.Now().UTC().Add(365 * 24 * time.Hour), Data: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(h.store).Apply(t.Context(), legacy); err != nil {
		t.Fatal(err)
	}
	if status, _ := h.login(t, "legacy-disabled"); status != http.StatusUnauthorized {
		t.Fatalf("legacy disabled login = %d, want 401", status)
	}
	if status, body := h.do(t, http.MethodPost,
		"/api/v1/secrets/auth-methods/token/enable", msTenantA,
		"machine-method-future-legacy-enable-1", nil); status != http.StatusOK {
		t.Fatalf("enable after future-dated legacy event = %d; body=%s", status, body)
	}
	if status, _ := h.login(t, "source-order-enabled"); status != http.StatusOK {
		t.Fatalf("source-order enabled login = %d, want 200", status)
	}
	if err := projections.New(h.store).Apply(t.Context(), legacy); err != nil {
		t.Fatalf("replay old future-dated event: %v", err)
	}
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("cold read-model rebuild: %v", err)
	}
	if status, _ := h.login(t, "cold-source-order-enabled"); status != http.StatusOK {
		t.Fatalf("cold source-order enabled login = %d, want 200", status)
	}
}

func TestMachineAuthMethodDisableRecoversFirstCommandBeforeEventAppend(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-auth pre-append recovery needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	registration, err := h.log.Append(t.Context(), events.Event{
		Type: projections.EventTenantRegistered, TenantID: msTenantA,
		Data: []byte(`{"name":"machine-auth-recovery-fixture"}`),
	})
	if err != nil {
		t.Fatalf("append fixture tenant registration: %v", err)
	}
	if err := projections.New(h.store).Apply(t.Context(), registration); err != nil {
		t.Fatalf("project fixture tenant registration: %v", err)
	}
	payload, err := json.Marshal(projections.MachineAuthMethodOverride{
		Name: "token", UpdatedBy: "recovery-operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	first := store.MachineAuthMethodCommand{
		TenantID: msTenantA, MethodName: "token", TargetDisabled: true,
		Event: events.Event{
			ID: "b10105b8-32b8-4f13-a7c4-60844862650d", Type: projections.EventMachineAuthMethodDisabled,
			TenantID: msTenantA, SchemaVersion: events.DefaultSchemaVersion,
			Time: time.Now().UTC().Truncate(time.Microsecond), Data: payload,
		},
	}
	canonical, created, err := h.store.ClaimMachineAuthMethodCommand(t.Context(), first)
	if err != nil || !created || canonical.Event.ID != first.Event.ID {
		t.Fatalf("pre-append claim: command=%+v created=%t err=%v", canonical, created, err)
	}
	if status, _ := h.login(t, "after-claim-before-append"); status != http.StatusUnauthorized {
		t.Fatalf("pre-append command admitted login: status=%d", status)
	}
	orch := orchestrator.NewOrchestrator(h.log, h.store, nil)
	if healed, err := orch.ReconcilePendingMachineAuthMethodCommands(t.Context()); err != nil || healed != 1 {
		t.Fatalf("pre-append recovery: healed=%d err=%v", healed, err)
	}
	if healed, err := orch.ReconcilePendingMachineAuthMethodCommands(t.Context()); err != nil || healed != 0 {
		t.Fatalf("recovery repeated command: healed=%d err=%v", healed, err)
	}
	retained := 0
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == msTenantA && event.Type == projections.EventMachineAuthMethodDisabled {
			if event.ID != first.Event.ID {
				t.Fatalf("recovery changed first event identity: %s", event.ID)
			}
			retained++
		}
		return nil
	}); err != nil || retained != 1 {
		t.Fatalf("recovery retained events=%d err=%v, want exact first one", retained, err)
	}
	if status, _ := h.login(t, "after-pre-append-recovery"); status != http.StatusUnauthorized {
		t.Fatalf("recovered disable admitted login: status=%d", status)
	}
}

func TestMachineAuthMethodDisableSerializesFinalBearerAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-auth admission race needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	secretKey := []byte("served-machine-method-race-key")
	orch := orchestrator.NewOrchestrator(h.log, h.store, nil)
	h.handler = api.New(h.store, orchestrator.NewMemoryIdempotency(), orch,
		api.WithInsecureHeaderResolver(), api.WithEventLog(h.log),
		api.WithSecrets(api.SecretsBackend{
			Store: h.store, SessionTTL: time.Hour,
			MachineAuthMethods: func(tenantID string) []authmethod.Method {
				if tenantID != msTenantA {
					return nil
				}
				return []authmethod.Method{heldMachineAuthMethod{entered: entered, release: release}}
			},
			CommandMAC: func(domain, material []byte) ([]byte, error) {
				message := make([]byte, 0, len(domain)+1+len(material))
				message = append(message, domain...)
				message = append(message, 0)
				message = append(message, material...)
				return crypto.HMACSHA256(secretKey, message), nil
			},
		}))
	response := make(chan int, 1)
	go func() {
		status, _ := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA,
			"held-login-before-disable", map[string]any{"method": "held", "credential": "fixture"})
		response <- status
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("machine verifier did not enter")
	}
	if status, body := h.do(t, http.MethodPost,
		"/api/v1/secrets/auth-methods/held/disable", msTenantA,
		"held-disable-during-verification", nil); status != http.StatusOK {
		close(release)
		t.Fatalf("disable while verifier held = %d; body=%s", status, body)
	}
	close(release)
	select {
	case status := <-response:
		if status != http.StatusUnauthorized {
			t.Fatalf("login after disable committed = %d, want 401", status)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("held login did not finish")
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 0 {
		t.Fatalf("disable race minted a session: %v", sessions)
	}
}

func TestMachineAuthMethodAdmissionUsesOneRequestConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-auth pool admission needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	secretKey := []byte("served-machine-method-pool-key")
	orch := orchestrator.NewOrchestrator(h.log, h.store, nil)
	h.handler = api.New(h.store, orchestrator.NewMemoryIdempotency(), orch,
		api.WithInsecureHeaderResolver(), api.WithEventLog(h.log),
		api.WithSecrets(api.SecretsBackend{
			Store: h.store, SessionTTL: time.Hour,
			MachineAuthMethods: func(tenantID string) []authmethod.Method {
				if tenantID != msTenantA {
					return nil
				}
				return []authmethod.Method{heldMachineAuthMethod{entered: entered, release: release}}
			},
			CommandMAC: func(domain, material []byte) ([]byte, error) {
				message := make([]byte, 0, len(domain)+1+len(material))
				message = append(message, domain...)
				message = append(message, 0)
				message = append(message, material...)
				return crypto.HMACSHA256(secretKey, message), nil
			},
		}))
	response := make(chan int, 1)
	go func() {
		status, _ := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA,
			"held-login-one-request-connection", map[string]any{"method": "held", "credential": "fixture"})
		response <- status
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("machine verifier did not enter")
	}
	pool := h.store.SystemPool()
	max := pool.Stat().MaxConns()
	if max < 2 {
		close(release)
		t.Fatalf("request pool has %d connections, want at least two", max)
	}
	var held []func()
	defer func() {
		for _, releaseConn := range held {
			releaseConn()
		}
	}()
	for i := int32(0); i < max-1; i++ {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn, err := pool.Acquire(ctx)
		cancel()
		if err != nil {
			close(release)
			t.Fatalf("reserve request connection %d/%d: %v", i+1, max-1, err)
		}
		held = append(held, conn.Release)
	}
	close(release)
	select {
	case status := <-response:
		if status != http.StatusOK {
			t.Fatalf("login with one available request connection = %d, want 200", status)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("login attempted nested request-pool acquisition")
	}
}

// The event log may retain a revocation even if PostgreSQL refuses its
// projection. Admission must read an independently committed denial before
// the event append, so the already-issued bearer cannot work in that gap.
func TestMachineSessionRevokeRefusesBearerDuringProjectionGap(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-session projection fault needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	status, login := h.login(t, "gap-workload")
	if status != http.StatusOK {
		t.Fatalf("machine login status=%d", status)
	}
	id, _ := login["session_id"].(string)
	bearer, _ := login["token"].(string)
	if id == "" || bearer == "" {
		t.Fatal("machine login omitted session ID or one-time bearer")
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); status != http.StatusOK {
		t.Fatalf("baseline bearer status=%d body=%s", status, body)
	}

	const trigger = "qa_machine_session_revoke_projection_fail"
	const function = "qa_machine_session_revoke_projection_fail_fn"
	clearFault := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := h.store.SystemPool().Exec(ctx,
			"DROP TRIGGER IF EXISTS "+trigger+" ON api_tokens; DROP FUNCTION IF EXISTS "+function+"()"); err != nil {
			t.Errorf("clear owned projection fault: %v", err)
		}
	}
	t.Cleanup(clearFault)
	_, err := h.store.SystemPool().Exec(t.Context(), fmt.Sprintf(`
		CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			IF NEW.tenant_id = '%s'::uuid AND NEW.id = '%s'::uuid AND NEW.revoked_at IS NOT NULL THEN
				RAISE EXCEPTION 'owned machine-session revocation projection fault';
			END IF;
			RETURN NEW;
		END $$;
		CREATE TRIGGER %s BEFORE UPDATE ON api_tokens
		FOR EACH ROW EXECUTE FUNCTION %s()`, function, msTenantA, id, trigger, function))
	if err != nil {
		t.Fatalf("install owned projection fault: %v", err)
	}

	revokePath := "/api/v1/secrets/sessions/" + id + "/revoke"
	status, _ = h.do(t, http.MethodPost, revokePath, msTenantA, "machine-gap-revoke-1", nil)
	if status != http.StatusInternalServerError {
		t.Fatalf("injected projection fault returned %d, want retryable 500", status)
	}
	revocations := 0
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID != msTenantA ||
			(event.Type != projections.EventMachineSessionRevoked && event.Type != projections.EventAPITokenRevoked) {
			return nil
		}
		var payload struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(event.Data, &payload); err != nil {
			return err
		}
		if payload.ID == id {
			revocations++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if revocations != 1 {
		t.Fatalf("retained exact revocations=%d, want 1", revocations)
	}
	staleSession, err := h.store.GetMachineSession(t.Context(), msTenantA, id)
	if err != nil || staleSession.Status != store.MachineSessionStatusActive {
		t.Fatalf("injected fault did not leave session SQL stale: status=%s err=%v", staleSession.Status, err)
	}
	staleToken, err := h.store.GetAPIToken(t.Context(), msTenantA, id)
	if err != nil || staleToken.RevokedAt != nil {
		t.Fatalf("injected fault did not leave token SQL stale: revoked=%v err=%v", staleToken.RevokedAt, err)
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); status != http.StatusUnauthorized {
		t.Fatalf("retained revocation admitted stale bearer: status=%d body=%s", status, body)
	}

	clearFault()
	status, body := h.do(t, http.MethodPost, revokePath, msTenantA, "machine-gap-revoke-1", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"revoked"`) {
		t.Fatalf("same-key recovery status=%d body=%s", status, body)
	}
	revocations = 0
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID != msTenantA ||
			(event.Type != projections.EventMachineSessionRevoked && event.Type != projections.EventAPITokenRevoked) {
			return nil
		}
		var payload struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(event.Data, &payload); err != nil {
			return err
		}
		if payload.ID == id {
			revocations++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if revocations != 1 {
		t.Fatalf("same-key recovery retained %d target revocations, want 1", revocations)
	}
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("cold read-model rebuild: %v", err)
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); status != http.StatusUnauthorized {
		t.Fatalf("cold rebuilt bearer status=%d body=%s", status, body)
	}
	rebuilt, err := h.store.GetMachineSession(t.Context(), msTenantA, id)
	if err != nil || rebuilt.Status != store.MachineSessionStatusRevoked {
		t.Fatalf("cold rebuilt session status=%s err=%v", rebuilt.Status, err)
	}
}

// A late duplicate start projection must not turn a terminal ledger row back
// to active after the linked bearer has been revoked.
func TestMachineSessionStartReplayCannotResurrectRevokedLedger(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-session replay needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	status, login := h.login(t, "replay-workload")
	if status != http.StatusOK {
		t.Fatalf("machine login status=%d", status)
	}
	id, _ := login["session_id"].(string)
	bearer, _ := login["token"].(string)
	var start events.Event
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.Type != projections.EventMachineSessionStarted || event.TenantID != msTenantA {
			return nil
		}
		var payload struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(event.Data, &payload); err != nil {
			return err
		}
		if payload.ID == id {
			start = event
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if start.ID == "" {
		t.Fatal("no retained exact machine-session start event")
	}
	if status, body := h.do(t, http.MethodPost, "/api/v1/secrets/sessions/"+id+"/revoke", msTenantA, "machine-replay-revoke-1", nil); status != http.StatusOK {
		t.Fatalf("baseline revoke status=%d body=%s", status, body)
	}
	if err := projections.New(h.store).Apply(t.Context(), start); err != nil {
		t.Fatalf("late start projection: %v", err)
	}
	ledger, err := h.store.GetMachineSession(t.Context(), msTenantA, id)
	if err != nil || ledger.Status != store.MachineSessionStatusRevoked || ledger.RevokedAt == nil {
		t.Fatalf("late start reopened terminal ledger: status=%s revoked=%v err=%v", ledger.Status, ledger.RevokedAt, err)
	}
	if status, body := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); status != http.StatusUnauthorized {
		t.Fatalf("late start reopened bearer status=%d body=%s", status, body)
	}
	var conflictingStart projections.MachineSessionStarted
	if err := json.Unmarshal(start.Data, &conflictingStart); err != nil {
		t.Fatal(err)
	}
	conflictingStart.Principal = "different-workload"
	conflictingData, err := json.Marshal(conflictingStart)
	if err != nil {
		t.Fatal(err)
	}
	conflictingEvent := start
	conflictingEvent.Data = conflictingData
	if err := projections.New(h.store).Apply(t.Context(), conflictingEvent); err == nil {
		t.Fatal("conflicting duplicate start silently displaced first-writer identity")
	}
	ledger, err = h.store.GetMachineSession(t.Context(), msTenantA, id)
	if err != nil || ledger.Status != store.MachineSessionStatusRevoked || ledger.Principal != "replay-workload" {
		t.Fatalf("conflicting replay changed terminal ledger: status=%s principal=%s err=%v", ledger.Status, ledger.Principal, err)
	}
}

func TestLegacyLedgerOnlyMachineSessionStillRevokes(t *testing.T) {
	if testing.Short() {
		t.Skip("served legacy machine-session replay needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	const id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	now := time.Now().UTC()
	payload, err := json.Marshal(projections.MachineSessionStarted{
		ID: id, Principal: "legacy-workload", Method: "token",
		Scopes: []string{"secrets:read"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	start, err := h.log.Append(t.Context(), events.Event{
		Type: projections.EventMachineSessionStarted, TenantID: msTenantA, Data: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := projections.New(h.store).Apply(t.Context(), start); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.GetAPIToken(t.Context(), msTenantA, id); !store.IsNotFound(err) {
		t.Fatalf("legacy ledger-only fixture unexpectedly has a bearer: %v", err)
	}
	path := "/api/v1/secrets/sessions/" + id + "/revoke"
	status, body := h.do(t, http.MethodPost, path, msTenantA, "legacy-ledger-revoke-1", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"revoked"`) {
		t.Fatalf("legacy ledger revoke status=%d body=%s", status, body)
	}
	if replayStatus, replayBody := h.do(t, http.MethodPost, path, msTenantA, "legacy-ledger-revoke-1", nil); replayStatus != status || string(replayBody) != string(body) {
		t.Fatalf("legacy same-key replay status=%d body=%s", replayStatus, replayBody)
	}
	if err := projections.New(h.store).Rebuild(t.Context(), h.log); err != nil {
		t.Fatalf("legacy cold rebuild: %v", err)
	}
	ledger, err := h.store.GetMachineSession(t.Context(), msTenantA, id)
	if err != nil || ledger.Status != store.MachineSessionStatusRevoked {
		t.Fatalf("legacy cold ledger status=%s err=%v", ledger.Status, err)
	}
}

func TestMachineLoginRejectsUnknownPermissionFromAuthenticator(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-login authorization test needs embedded postgres")
	}
	h := newMachineSessionHarnessWithScopes(t, []string{"made-up:permission"})
	previewStatus, previewBody := h.do(t, http.MethodPost, "/api/v1/secrets/login/preview", msTenantA, "", map[string]any{"method": "token"})
	if previewStatus != http.StatusOK || !strings.Contains(string(previewBody), `"ready":false`) || !strings.Contains(string(previewBody), `"scope_grant"`) {
		t.Fatalf("unknown-scope preview = %d/%s, want an explicit scope blocker", previewStatus, previewBody)
	}
	status, result := h.login(t, "misconfigured-workload")
	if status != http.StatusUnauthorized {
		t.Fatalf("machine login with unknown API scope = %d/%v, want generic 401", status, result)
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 0 {
		t.Fatalf("invalid permission source created a bearer/session: %v", sessions)
	}
}

func TestMachineLoginPreviewIsEffectFreeTenantBoundAndRecoveryAware(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-login preview test needs embedded postgres")
	}
	h := newMachineSessionHarness(t)

	preview := func(tenantID string) (int, map[string]any, []byte) {
		t.Helper()
		status, body := h.do(t, http.MethodPost, "/api/v1/secrets/login/preview", tenantID, "", map[string]any{"method": "token"})
		var result map[string]any
		if status == http.StatusOK {
			if err := json.Unmarshal(body, &result); err != nil {
				t.Fatalf("decode machine-login preview: %v; body=%s", err, body)
			}
		}
		return status, result, body
	}

	status, plan, body := preview(msTenantA)
	if status != http.StatusOK {
		t.Fatalf("preview = %d; body=%s", status, body)
	}
	if plan["capability"] != "F58" || plan["operation"] != "test_machine_login" || plan["ready"] != true || plan["effect_free"] != true {
		t.Fatalf("preview identity/readiness = %v", plan)
	}
	method, ok := plan["method"].(map[string]any)
	if !ok || method["name"] != "token" || method["type"] != "token" || method["source"] != "builtin" || method["disabled"] == true {
		t.Fatalf("preview method = %v", plan["method"])
	}
	if plan["session_ttl_seconds"] != float64(3600) || plan["required_permission"] != "secrets:read" {
		t.Fatalf("preview lifetime/permission = %v/%v", plan["session_ttl_seconds"], plan["required_permission"])
	}
	if plan["tenant_binding"] == "" || plan["credential_format"] == "" || plan["request_fingerprint"] == "" {
		t.Fatalf("preview omitted tenant/credential/fingerprint detail: %v", plan)
	}
	// M4-L1: the preview says whether the credential logs in once.
	if reuse, _ := plan["credential_reuse"].(string); plan["single_use"] != false || !strings.HasPrefix(reuse, "Reusable") {
		t.Fatalf("preview reuse = %v %q, want a reusable machine token said so", plan["single_use"], reuse)
	}
	for _, key := range []string{"prerequisites", "execute_writes", "recovery_steps", "verification_steps", "cli_argv"} {
		values, exists := plan[key].([]any)
		if !exists || len(values) == 0 {
			t.Fatalf("preview %s = %T/%v, want a non-empty plan", key, plan[key], plan[key])
		}
	}
	for _, key := range []string{"blockers", "preview_writes", "preview_external_effects"} {
		values, exists := plan[key].([]any)
		if !exists || len(values) != 0 {
			t.Fatalf("ready preview %s = %T/%v, want empty", key, plan[key], plan[key])
		}
	}
	if strings.Contains(string(body), "served-machine-auth-secret") || strings.Contains(string(body), "credential") && strings.Contains(string(body), "served-machine") {
		t.Fatalf("preview leaked secret material: %s", body)
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 0 {
		t.Fatalf("preview created machine sessions: %v", sessions)
	}

	_, repeated, _ := preview(msTenantA)
	if repeated["request_fingerprint"] != plan["request_fingerprint"] {
		t.Fatalf("identical preview fingerprint changed: %v != %v", repeated["request_fingerprint"], plan["request_fingerprint"])
	}
	_, tenantBPlan, _ := preview(msTenantB)
	if tenantBPlan["request_fingerprint"] == plan["request_fingerprint"] {
		t.Fatal("machine-login preview fingerprint is not tenant-bound")
	}
	credential, err := h.token.Issue("preview-workload", time.Now().Add(10*time.Minute))
	if err != nil {
		t.Fatalf("issue preview-bound credential: %v", err)
	}

	if status, body = h.do(t, http.MethodPost, "/api/v1/secrets/auth-methods/token/disable", msTenantA, "preview-disable-1", nil); status != http.StatusOK {
		t.Fatalf("disable method = %d; body=%s", status, body)
	}
	status, blocked, body := preview(msTenantA)
	if status != http.StatusOK || blocked["ready"] != false {
		t.Fatalf("disabled-method preview = %d/%v; body=%s", status, blocked, body)
	}
	blockers, ok := blocked["blockers"].([]any)
	if !ok || len(blockers) == 0 || !strings.Contains(strings.ToLower(fmt.Sprint(blockers)), "disabled") {
		t.Fatalf("disabled-method blockers = %v", blocked["blockers"])
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 0 {
		t.Fatalf("blocked preview created machine sessions: %v", sessions)
	}
	status, body = h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, "stale-reviewed-login", map[string]any{
		"method": "token", "credential": credential, "preview_fingerprint": plan["request_fingerprint"],
	})
	if status != http.StatusConflict || strings.Contains(string(body), credential) {
		t.Fatalf("stale reviewed login = %d; body=%s", status, body)
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 0 {
		t.Fatalf("stale reviewed login created machine sessions: %v", sessions)
	}
}

func TestMachineLoginRequiresRequestBoundIdempotency(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-login idempotency test needs embedded postgres")
	}
	h := newMachineSessionHarness(t)
	credential, err := h.token.Issue("idempotent-workload", time.Now().Add(10*time.Minute))
	if err != nil {
		t.Fatalf("issue machine credential: %v", err)
	}
	body := map[string]any{"method": "token", "credential": credential}

	status, response := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, "", body)
	if status != http.StatusBadRequest || !strings.Contains(string(response), "Idempotency-Key") {
		t.Fatalf("login without idempotency key = %d; body=%s", status, response)
	}

	status, first := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, "machine-login-idem-1", body)
	if status != http.StatusOK {
		t.Fatalf("first login = %d; body=%s", status, first)
	}
	replayStatus, replay := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, "machine-login-idem-1", body)
	if replayStatus != status || string(replay) != string(first) {
		t.Fatalf("login replay mismatch: %d/%s vs %d/%s", replayStatus, replay, status, first)
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 1 {
		t.Fatalf("idempotent replay created %d session rows, want 1: %v", len(sessions), sessions)
	}

	otherCredential, err := h.token.Issue("different-workload", time.Now().Add(10*time.Minute))
	if err != nil {
		t.Fatalf("issue changed machine credential: %v", err)
	}
	conflictStatus, conflict := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, "machine-login-idem-1", map[string]any{
		"method": "token", "credential": otherCredential,
	})
	if conflictStatus != http.StatusConflict || strings.Contains(string(conflict), credential) || strings.Contains(string(conflict), otherCredential) {
		t.Fatalf("changed login replay = %d; body=%s", conflictStatus, conflict)
	}
	if sessions := listSessions(t, h, msTenantA); len(sessions) != 1 {
		t.Fatalf("conflicting replay created %d session rows, want 1: %v", len(sessions), sessions)
	}
}

func (h *machineSessionHarness) do(t *testing.T, method, path, tenantID, idemKey string, body any) (int, []byte) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	} else {
		reader = strings.NewReader("")
	}
	req := httptest.NewRequest(method, path, reader)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-ID", tenantID)
	req.Header.Set("X-Roles", "admin")
	req.Header.Set("X-Subject", "operator-1")
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (h *machineSessionHarness) doBearer(t *testing.T, method, path, bearer string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Authorization", "Bearer "+bearer)
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (h *machineSessionHarness) login(t *testing.T, principal string) (int, map[string]any) {
	t.Helper()
	credential, err := h.token.Issue(principal, time.Now().Add(10*time.Minute))
	if err != nil {
		t.Fatalf("issue token credential: %v", err)
	}
	h.loginID++
	status, body := h.do(t, http.MethodPost, "/api/v1/secrets/login", msTenantA, fmt.Sprintf("machine-session-login-%d", h.loginID), map[string]any{
		"method": "token", "credential": credential,
	})
	var out map[string]any
	if status == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode login: %v; body=%s", err, body)
		}
	}
	return status, out
}

func listSessions(t *testing.T, h *machineSessionHarness, tenantID string) []map[string]any {
	t.Helper()
	status, body := h.do(t, http.MethodGet, "/api/v1/secrets/sessions", tenantID, "", nil)
	if status != http.StatusOK {
		t.Fatalf("list sessions = %d; body=%s", status, body)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	return out.Items
}

func TestMachineSessionLedgerServed(t *testing.T) {
	if testing.Short() {
		t.Skip("served machine-session test needs embedded postgres")
	}
	h := newMachineSessionHarness(t)

	// 1. Login issues a session AND a ledger row (secrets.session.started).
	status, login := h.login(t, "payments-bot")
	if status != http.StatusOK {
		t.Fatalf("machine login = %d", status)
	}
	sessionID, _ := login["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("login response missing session_id: %v", login)
	}
	bearer, _ := login["token"].(string)
	if !strings.HasPrefix(bearer, auth.TokenPrefix) {
		t.Fatalf("login response missing one-time API bearer: %v", login)
	}
	if scopes, ok := login["scopes"].([]any); !ok || len(scopes) != 1 || scopes[0] != "secrets:read" {
		t.Fatalf("login response scopes = %v, want [secrets:read]", login["scopes"])
	}
	// The returned bearer is not a receipt: it authorizes the exact reviewed
	// scope through the production token resolver, with no trusted identity headers.
	if useStatus, useBody := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); useStatus != http.StatusOK {
		t.Fatalf("machine session bearer use = %d; body=%s", useStatus, useBody)
	}
	items := listSessions(t, h, msTenantA)
	if len(items) != 1 || items[0]["id"] != sessionID || items[0]["principal"] != "payments-bot" || items[0]["status"] != "active" {
		t.Fatalf("ledger after login = %v", items)
	}

	// 2. Tenant isolation: tenant B sees an empty ledger (RLS, AN-1).
	if other := listSessions(t, h, msTenantB); len(other) != 0 {
		t.Fatalf("tenant-b ledger should be empty, got %v", other)
	}

	// 3. Revocation is an idempotent event-sourced mutation (AN-5, AN-2).
	revokePath := "/api/v1/secrets/sessions/" + sessionID + "/revoke"
	status, body := h.do(t, http.MethodPost, revokePath, msTenantA, "revoke-key-1", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"revoked"`) {
		t.Fatalf("revoke = %d; body=%s", status, body)
	}
	// Same idempotency key: identical replay.
	replayStatus, replayBody := h.do(t, http.MethodPost, revokePath, msTenantA, "revoke-key-1", nil)
	if replayStatus != status || string(replayBody) != string(body) {
		t.Fatalf("revoke replay mismatch: %d/%s vs %d/%s", replayStatus, replayBody, status, body)
	}
	// Fresh key: the apply itself is idempotent — still revoked, original facts kept.
	status2, body2 := h.do(t, http.MethodPost, revokePath, msTenantA, "revoke-key-2", nil)
	if status2 != http.StatusOK || !strings.Contains(string(body2), `"revoked"`) {
		t.Fatalf("second revoke = %d; body=%s", status2, body2)
	}
	items = listSessions(t, h, msTenantA)
	if len(items) != 1 || items[0]["status"] != "revoked" || items[0]["revoked_by"] != "operator-1" {
		t.Fatalf("ledger after revoke = %v", items)
	}
	// Revoking the session atomically revokes the linked bearer, not merely the
	// human-readable ledger row.
	if useStatus, useBody := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", bearer); useStatus != http.StatusUnauthorized {
		t.Fatalf("revoked machine session bearer = %d, want 401; body=%s", useStatus, useBody)
	}

	// 4. Missing Idempotency-Key is refused (AN-5).
	if noKeyStatus, _ := h.do(t, http.MethodPost, revokePath, msTenantA, "", nil); noKeyStatus != http.StatusBadRequest {
		t.Fatalf("revoke without idempotency key = %d, want 400", noKeyStatus)
	}

	// 5. Disable overlay: refused at the login exchange itself.
	status, body = h.do(t, http.MethodPost, "/api/v1/secrets/auth-methods/token/disable", msTenantA, "disable-key-1", nil)
	if status != http.StatusOK {
		t.Fatalf("disable method = %d; body=%s", status, body)
	}
	if loginStatus, _ := h.login(t, "payments-bot"); loginStatus == http.StatusOK {
		t.Fatalf("login against a disabled method succeeded")
	}
	// The projection reflects the overlay.
	status, body = h.do(t, http.MethodGet, "/api/v1/secrets/auth-methods", msTenantA, "", nil)
	if status != http.StatusOK || !strings.Contains(string(body), `"disabled":true`) {
		t.Fatalf("auth-methods after disable = %d; body=%s", status, body)
	}

	// 6. Re-enable restores the exchange.
	if status, body = h.do(t, http.MethodPost, "/api/v1/secrets/auth-methods/token/enable", msTenantA, "enable-key-1", nil); status != http.StatusOK {
		t.Fatalf("enable method = %d; body=%s", status, body)
	}
	loginStatus, genericRevocation := h.login(t, "payments-bot")
	if loginStatus != http.StatusOK {
		t.Fatalf("login after re-enable = %d, want 200", loginStatus)
	}
	secondID, _ := genericRevocation["session_id"].(string)
	secondBearer, _ := genericRevocation["token"].(string)
	if status, body = h.do(t, http.MethodDelete, "/api/v1/access/api-tokens/"+secondID, msTenantA, "generic-token-revoke-1", nil); status != http.StatusNoContent {
		t.Fatalf("generic API-token revoke of machine session = %d; body=%s", status, body)
	}
	if useStatus, useBody := h.doBearer(t, http.MethodGet, "/api/v1/secrets/auth-methods", secondBearer); useStatus != http.StatusUnauthorized {
		t.Fatalf("generically revoked machine bearer = %d, want 401; body=%s", useStatus, useBody)
	}
	items = listSessions(t, h, msTenantA)
	if len(items) < 2 || items[0]["id"] != secondID || items[0]["status"] != "revoked" {
		t.Fatalf("machine ledger did not follow generic bearer revocation: %v", items)
	}

	// 7. Unknown method names are refused, not silently recorded.
	if status, _ = h.do(t, http.MethodPost, "/api/v1/secrets/auth-methods/nonsense/disable", msTenantA, "disable-key-2", nil); status != http.StatusNotFound {
		t.Fatalf("disable unknown method = %d, want 404", status)
	}
}

func TestMachineSessionLedgerHonestWhenNotConfigured(t *testing.T) {
	// Without the event log + store, the login exchange still works (pre-C-S3
	// behavior) and the ledger says it is not enabled instead of serving an
	// empty list.
	handler := api.New(nil, nil, nil, api.WithInsecureHeaderResolver(), api.WithSecrets(api.SecretsBackend{
		AuthSecret: []byte("unit-secret"),
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/sessions", nil)
	req.Header.Set("X-Tenant-ID", msTenantA)
	req.Header.Set("X-Roles", "admin")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "ledger requires") {
		t.Fatalf("unconfigured ledger = %d; body=%s", rec.Code, rec.Body.String())
	}
}
