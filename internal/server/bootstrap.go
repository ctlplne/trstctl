// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/app"
	"trstctl.com/trstctl/internal/assistant"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/secrets"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

// TokenCreateOptions parameterizes the local bootstrap/recovery command that
// mints a tenant-scoped API token (WIRE-002).
type TokenCreateOptions struct {
	// TenantID is the tenant the token is scoped to. It is required and must be a
	// UUID. The bootstrap registers it through the event-sourced spine when new;
	// for an existing tenant it verifies the exact retained registration envelope
	// before minting (so the read model and audit trail stay projections of the log,
	// AN-2). A single-tenant deployment uses one well-known tenant id here.
	TenantID string
	// AllowUnassignedNames registers a second tenant although the first one's
	// certificates from the built-in issuing CA then no longer renew (see
	// admitSecondTenant).
	AllowUnassignedNames bool
	// TenantName is the human label recorded for a freshly registered tenant. It is
	// ignored when the tenant already exists.
	TenantName string
	// Subject is the token's principal subject (who the token acts as), recorded on
	// the token and stamped onto every event the token's requests append.
	Subject string
	// Scopes is the exact permission set granted to the token. When empty the
	// bootstrap grants BootstrapAdminScopes — the bounded permissions needed for
	// first-run discovery and routine administration. Issuance authority
	// (certs:issue) and separately delegated high-risk permissions stay excluded,
	// so a bootstrap credential cannot self-issue a certificate (RED-004). The
	// bootstrap mints an API credential only; it invokes no signing/issuance path.
	Scopes []string
	// ExpiresIn is the token's lifetime. Zero takes the deployment's API token
	// lifetime limit (auth.api_tokens.max_lifetime, 90 days unless set); a
	// longer one is refused. Where the operator set that limit to 0 (unlimited)
	// and names no lifetime, the token does not expire (C0193).
	ExpiresIn time.Duration
	// Assistant makes a key for an AI assistant in place of an access key. Subject then
	// names the assistant, and OwnerID may name the owner record that answers for it.
	Assistant bool
	OwnerID   string
	// Reason says why a provider makes the token; a customer that its own people hold reads it.
	Reason string
	// AuthorityID and ProfileName limit the token to one certificate authority and one
	// certificate rule. Naming either makes the token's scope exactly certs:issue.
	AuthorityID, ProfileName string
	// Claimed selects the installation's own workspace instead of TenantID (see
	// installationWorkspace). It never registers a workspace.
	Claimed bool
	// HostUser and HostName are the operating-system user and the host of the command; the token
	// records them as who made it on the host.
	HostUser, HostName string
}

// claimedPlaceholderTenant stands in for a claimed workspace while the other
// options are validated, before the store that names it is open.
const claimedPlaceholderTenant = "00000000-0000-4000-8000-000000000000"

var errNoClaimedWorkspace = errors.New("no unique workspace of this installation: no first administrator claimed one, and it has none or several. " +
	"Name one with --tenant <UUID>; an unknown UUID registers a new one")

// installationWorkspace names this installation's own workspace: the one that its first
// administrator claimed or, before that, the one that its first start registered. So a first
// token needs no browser, and no second workspace beside the first: with two, the built-in CA
// signs only names assigned to each. Whoever runs the command can read the setup link too.
func installationWorkspace(ctx context.Context, log *events.Log, st *store.Store) (string, error) {
	tenantID, found, err := st.LocalSignInTenant(ctx)
	if err != nil || found {
		return tenantID, err
	}
	tenantID, count, err := st.SoleTenantID(ctx)
	if err != nil {
		return "", err
	}
	if count == 1 {
		ours, err := registeredByFirstRun(ctx, log, st, tenantID)
		if err != nil {
			return "", err
		}
		if ours {
			return tenantID, nil
		}
	}
	return "", errNoClaimedWorkspace
}

// resolveClaimedWorkspace is installationWorkspace with its retained registration proved. A
// missing, ambiguous or vanished workspace is an error, never a new registration.
func resolveClaimedWorkspace(ctx context.Context, log *events.Log, st *store.Store) (string, error) {
	tenantID, err := installationWorkspace(ctx, log, st)
	if err != nil {
		return "", err
	}
	if _, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, log, st, tenantID); err != nil {
		return "", err
	}
	return tenantID, nil
}

// TokenCreateUsesExternalStore reports whether a direct token command reaches
// the deployment's own PostgreSQL rather than starting a bundled database in
// its working directory.
func TokenCreateUsesExternalStore(cfg *config.Config) bool {
	return cfg != nil && cfg.Postgres.Mode == config.PostgresExternal
}

// bootstrapTokenExpiry resolves the expiry of a locally minted token against
// the deployment's API token lifetime limit.
func bootstrapTokenExpiry(cfg *config.Config, requested time.Duration, now time.Time) (*time.Time, error) {
	if requested < 0 {
		return nil, errors.New("bootstrap: the token lifetime must not be negative")
	}
	limit, err := cfg.Auth.APITokens.MaxLifetimeValue()
	if err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	if limit > 0 && requested > limit {
		return nil, fmt.Errorf("bootstrap: the token lifetime %s exceeds auth.api_tokens.max_lifetime (%s)", requested, limit)
	}
	if requested == 0 {
		requested = limit
	}
	if requested == 0 {
		return nil, nil
	}
	at := now.Add(requested).UTC()
	return &at, nil
}

// limitCustomerHostToken keeps a token of the deployment host short in a provider's customer
// that its own people hold: at most the hours that the customer allows.
func limitCustomerHostToken(ctx context.Context, st *store.Store, command *bootstrapTokenCommand, now time.Time) (bool, error) {
	held, err := heldProviderCustomer(ctx, st, command.TenantID)
	if err != nil || !held {
		return false, err
	}
	if command.Reason == "" {
		return false, errors.New("bootstrap: this customer's own people hold the workspace and read what is done here. Add --reason <why>")
	}
	own, _, err := st.ProviderPermissionsFor(ctx, command.TenantID)
	if err != nil {
		return false, err
	}
	hours := store.DefaultHostTokenHours
	if own.MaxHostTokenHours != nil && *own.MaxHostTokenHours > 0 {
		hours = *own.MaxHostTokenHours
	}
	command.expiresAt, err = hostTokenExpiry(command.ExpiresIn, command.expiresAt, time.Duration(hours)*time.Hour, now)
	return true, err
}

// heldProviderCustomer reports whether the tenant is a provider's customer that its own people
// hold.
func heldProviderCustomer(ctx context.Context, st *store.Store, tenantID string) (bool, error) {
	customer, err := st.ProviderCustomer(ctx, tenantID)
	if err != nil || !customer {
		return false, err
	}
	return st.TenantClaimed(ctx, tenantID)
}

// hostActor names who ran a host command.
func hostActor(user, host string) string {
	if user == "" {
		user = "an unnamed user"
	}
	if host == "" {
		return user
	}
	return user + "@" + host
}

// hostTokenExpiry ends a token within limit: a request for longer is refused, and a request for
// no particular lifetime gets the limit.
func hostTokenExpiry(requested time.Duration, planned *time.Time, limit time.Duration, now time.Time) (*time.Time, error) {
	if requested > limit {
		return nil, fmt.Errorf("bootstrap: this customer's own people hold the workspace, so a token made on this host lives at most %s. "+
			"Use --expires-in %s or less, or ask the customer's administrator to allow longer", limit, limit)
	}
	latest := now.Add(limit).UTC()
	if planned != nil && planned.Before(latest) {
		return planned, nil
	}
	return &latest, nil
}

// BootstrapAdminScopes is the bounded default scope set for the first bootstrap
// token. It grants read-only capability discovery plus the core permissions needed
// to configure and inspect a fresh platform. It DELIBERATELY omits certs:issue and
// separately delegated high-risk permissions. Minting the first credential must
// not hand out issuance authority — that gate stays behind the RA split
// (certs:request -> approve -> certs:issue); this token only creates an API
// credential and never touches the signer (RED-004 / AN-4).
func BootstrapAdminScopes() []string {
	return []string{
		string(authz.CapabilitiesRead),
		string(authz.OwnersRead), string(authz.OwnersWrite),
		string(authz.IssuersRead), string(authz.IssuersWrite),
		string(authz.IdentitiesRead), string(authz.IdentitiesWrite),
		string(authz.CertsRead), string(authz.CertsWrite),
		string(authz.ProfilesRead), string(authz.ProfilesWrite),
		string(authz.AuditRead), string(authz.GraphRead),
		string(authz.RiskRead),
		string(authz.AgentsRead), string(authz.AgentsWrite),
		string(authz.AccessRead), string(authz.AccessWrite),
		// certs:request is granted so the operator can drive the RA request side;
		// certs:issue is INTENTIONALLY withheld (the loaded-gun guard, RED-004).
		string(authz.CertsRequest),
	}
}

// RunTokenCreate is the network-trust-free local bootstrap/recovery command that
// mints a tenant-scoped API token and returns its raw secret (WIRE-002). It is the
// served path's missing on-ramp: with OIDC not yet wired and every guarded route
// failing closed (401), a fresh binary otherwise has no obtainable credential. It
// can also recover an existing tenant after its prior raw token or short-lived
// idempotency receipt is gone, but only after matching the tenant read model to
// its exact retained registration event. It requires NO existing HTTP credential
// because it is an operator/admin command inside datastore and signer/audit
// custody, not an HTTP call.
//
// It opens the datastore exactly as Run does (bundled single-node, or external by
// DSN), applies pending migrations, registers a new tenant through the
// event-sourced spine or verifies an existing tenant against that spine, then
// emits the token-created event and projects it under the tenant's
// row-level-security context (AN-1/AN-2). Only the token's hash is stored; the raw secret is
// returned to the caller exactly once and is NEVER written to any log.
//
// It deliberately touches no signing/issuance authority: it creates an API
// credential and nothing else, so bootstrapping a first token cannot open
// self-issue (RED-004).
func RunTokenCreate(ctx context.Context, cfg *config.Config, opts TokenCreateOptions) (rawToken []byte, err error) {
	_, raw, err := runTokenCreate(ctx, cfg, opts)
	return raw, err
}

// RunClaimedTokenCreate mints a token for the claimed workspace of a
// deployment on external PostgreSQL, such as Compose, and names that
// workspace. A bundled database is refused: the command would start a new one.
func RunClaimedTokenCreate(ctx context.Context, cfg *config.Config, opts TokenCreateOptions) (tenantID string, rawToken []byte, err error) {
	if !TokenCreateUsesExternalStore(cfg) {
		return "", nil, errors.New("bootstrap: --claimed without the running embedded service needs postgres.mode external")
	}
	if opts.TenantID != "" || opts.TenantName != "" {
		return "", nil, errors.New("bootstrap: a claimed workspace command cannot specify a tenant")
	}
	opts.Claimed = true
	return runTokenCreate(ctx, cfg, opts)
}

func runTokenCreate(ctx context.Context, cfg *config.Config, opts TokenCreateOptions) (tenantID string, rawToken []byte, err error) {
	probe := opts
	if opts.Claimed {
		probe.TenantID = claimedPlaceholderTenant
	}
	command, err := prepareBootstrapToken(cfg, probe)
	if err != nil {
		return "", nil, err
	}

	// A quiet logger: the bundled-datastore startup logs through it, but the token
	// itself is NEVER handed to a logger. We discard at warn+ to keep the command's
	// stdout clean for the one thing it prints — the raw token.
	logger := slog.New(slog.NewTextHandler(discardWriter{}, &slog.HandlerOptions{Level: slog.LevelError}))

	dsn, stopPG, err := openDatastore(cfg, logger)
	if err != nil {
		return "", nil, err
	}
	defer func() {
		if stopPG != nil {
			_ = stopPG()
		}
	}()

	st, err := store.Open(ctx, dsn)
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: open store: %w", err)
	}
	defer st.Close()

	// Apply the schema so a genuinely fresh datastore works on first run. The
	// migration runner serializes on a PostgreSQL advisory lock, so this is safe to
	// run alongside a starting control plane.
	if err := st.Migrate(ctx); err != nil {
		return "", nil, fmt.Errorf("bootstrap: migrate: %w", err)
	}

	// Register the tenant through the event-sourced spine so the tenants read model
	// is built by a projection of the log, never written directly (AN-2). The fixed
	// idempotency key makes re-running the bootstrap for the same tenant a no-op
	// rather than a second registration (AN-5).
	signerRuntime, auditKey, err := openAdminAuditSigningRuntime(ctx, signerLicenseConfig(ctx, cfg, st))
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: audit signing key: %w", err)
	}
	defer signerRuntime.Close()
	kek, err := secrets.LoadOrCreateKEK(cfg.Secrets.KEKFile)
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: provision credential KEK: %w", err)
	}
	defer kek.Destroy()
	core, err := newRunTenantCustodyCore(cfg, st, kek, signerRuntime.signer)
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: tenant result protection: %w", err)
	}
	log, protection, err := openConfiguredEventSourceWithCustody(ctx, cfg, st, auditKey, true, nil, core)
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: open event log: %w", err)
	}
	defer func() { _ = protection.Close() }()
	defer func() { _ = log.Close() }()
	if _, err := core.migrator.MigrateAll(ctx); err != nil {
		return "", nil, fmt.Errorf("bootstrap: migrate historical idempotency results before mutation: %w", err)
	}

	svc := app.New(log, st, core.protector)
	defer svc.Close()
	newTenant := false
	if opts.Claimed {
		if command.TenantID, err = resolveClaimedWorkspace(ctx, log, st); err != nil {
			return "", nil, fmt.Errorf("bootstrap: %w", err)
		}
	} else if newTenant, err = registerOrVerifyBootstrapTenant(ctx, log, st, svc.RegisterTenant, command.TenantID, command.TenantName,
		func(ctx context.Context) error {
			return admitHostTenant(ctx, st, tenantnames.Book{File: cfg.CA.TenantDNSNamespaces}, command.AllowUnassignedNames)
		}); err != nil {
		return "", nil, err
	}
	// The local command has no served startup worker. Catch the read model up
	// before attaching the same projection admission used by served mutations.
	// A failed catch-up leaves the guarded event source closed to new core writes.
	projector, err := catchUpReadModel(ctx, Deps{
		Store: st, Log: log, TenantCrypto: core.access,
		AuditSigningKey: auditKey, eventProtection: protection,
	})
	if err != nil {
		return "", nil, fmt.Errorf("bootstrap: catch up read model: %w", err)
	}
	protection.attachAdmissionProjector(projector)
	raw, err := mintBootstrapToken(ctx, st, orchestrator.NewOrchestrator(log, st, nil), command, newTenant)
	return command.TenantID, raw, err
}

type bootstrapTokenCommand struct {
	TokenCreateOptions
	expiresAt *time.Time
}

func prepareBootstrapToken(cfg *config.Config, opts TokenCreateOptions) (bootstrapTokenCommand, error) {
	if opts.TenantID == "" {
		return bootstrapTokenCommand{}, errors.New("bootstrap: a tenant id is required (--tenant); it must be a UUID")
	}
	if opts.Assistant {
		if err := shapeHostAssistantKey(cfg, &opts); err != nil {
			return bootstrapTokenCommand{}, err
		}
	} else if opts.OwnerID != "" || strings.HasPrefix(opts.Subject, auth.AssistantSubjectPrefix) {
		return bootstrapTokenCommand{}, errors.New("bootstrap: an owner and a subject that starts with " + auth.AssistantSubjectPrefix + " belong to a key for an assistant; add --assistant")
	}
	if opts.Subject == "" {
		opts.Subject = "bootstrap-admin"
	}
	if auth.ReservedSubject(opts.Subject) {
		return bootstrapTokenCommand{}, fmt.Errorf("bootstrap: token subject must not start with %q (reserved for the control plane)", auth.ReservedSubjectPrefix)
	}
	scopes := opts.Scopes
	switch {
	case len(scopes) == 0 && (opts.AuthorityID != "" || opts.ProfileName != ""):
		scopes = []string{string(authz.CertsIssue)}
	case len(scopes) == 0:
		scopes = BootstrapAdminScopes()
	}
	expiresAt, err := bootstrapTokenExpiry(cfg, opts.ExpiresIn, time.Now())
	if err != nil {
		return bootstrapTokenCommand{}, err
	}

	opts.Scopes = scopes
	return bootstrapTokenCommand{TokenCreateOptions: opts, expiresAt: expiresAt}, nil
}

func registerOrVerifyBootstrapTenant(ctx context.Context, log *events.Log, st *store.Store,
	register func(context.Context, string, string, string) error, tenantID, tenantName string,
	admit func(context.Context) error,
) (bool, error) {
	// A new tenant still goes through the event-sourced registration command. An
	// existing tenant instead has its read-model pointer verified against the
	// exact retained tenant.registered envelope. That is the local break-glass
	// path after the generic seven-day idempotency receipt expires: it neither
	// fabricates a receipt nor appends a second registration. Direct datastore
	// plus signer/audit custody is already this server-admin command's boundary;
	// the HTTP API remains fully authenticated.
	_, tenantErr := st.GetTenant(ctx, tenantID)
	newTenant := false
	switch {
	case tenantErr == nil:
		if _, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, log, st, tenantID); err != nil {
			return false, fmt.Errorf("bootstrap: verify existing tenant registration: %w", err)
		}
	case errors.Is(tenantErr, pgx.ErrNoRows):
		if err := admit(ctx); err != nil {
			return false, fmt.Errorf("bootstrap: %w. To go on without them, add --allow-unassigned-names", err)
		}
		if err := register(ctx, tenantID, tenantName, "bootstrap-tenant:"+tenantID); err != nil {
			return false, fmt.Errorf("bootstrap: register tenant: %w", err)
		}
		newTenant = true
	default:
		return false, fmt.Errorf("bootstrap: inspect tenant: %w", tenantErr)
	}
	return newTenant, nil
}

func mintBootstrapToken(ctx context.Context, st *store.Store, orch *orchestrator.Orchestrator, command bootstrapTokenCommand, newTenant bool) ([]byte, error) {
	if newTenant {
		// Owner decision 2026-10-24: a new tenant starts with control-plane key
		// generation off. The decision has a stable ID, so a rerun after a crash
		// records it once.
		registered := events.ContextWithActor(ctx, events.Actor{Subject: "trstctl:local-bootstrap"})
		if _, err := orch.SetControlPlaneKeygen(registered, command.TenantID, projections.ControlPlaneKeygenSet{
			Enabled: false, Source: store.ControlPlaneKeygenSourceRegistration,
			Reason: "a new tenant starts with control-plane key generation off",
		}); err != nil {
			return nil, fmt.Errorf("bootstrap: record the new tenant's key generation default: %w", err)
		}
	}

	held := false
	if !newTenant {
		var err error
		if held, err = limitCustomerHostToken(ctx, st, &command, time.Now()); err != nil {
			return nil, err
		}
	}

	// Bootstrap is a local custody-authorized command, not the target subject's
	// authenticated HTTP session. Name that mechanism honestly in the audit actor.
	// Reuse the served token command so the immutable event is the source of truth
	// and the token row is its tenant-scoped projection. Raw material stays outside
	// both the event and the database and is wiped by the command on failure.
	// A live projector may briefly hold the tenant's event-protection lock.
	// Acquire it BEFORE token generation and retry only while the callback has
	// never run. Once the callback begins, a failure could follow an appended
	// event; retrying then would mint another raw token that cannot be recovered.
	window := time.NewTimer(30 * time.Second)
	defer window.Stop()
	for {
		entered := false
		var raw []byte
		err := st.WithTenantEventProtection(ctx, command.TenantID, func(protected context.Context) error {
			entered = true
			mintCtx := events.ContextWithActor(protected, events.Actor{Subject: eventspec.LocalTokenCreateActor})
			mintCtx = orchestrator.WithHostMinter(mintCtx, command.HostUser, command.HostName)
			minted, mintErr := mintHostCredential(mintCtx, st, orch, command)
			raw = minted
			if mintErr == nil && held {
				mintErr = orch.RecordProviderHostAction(protected, command.TenantID, projections.ProviderHostAction{
					Action: projections.HostActionToken, By: hostActor(command.HostUser, command.HostName), Subject: command.Subject,
					Scopes: command.Scopes, ExpiresAt: command.expiresAt, Reason: command.Reason, At: time.Now().UTC()})
			}
			return mintErr
		})
		if err == nil {
			return raw, nil
		}
		if entered || !errors.Is(err, store.ErrDatastoreBusy) {
			return nil, fmt.Errorf("bootstrap: record token: %w", err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("bootstrap: wait for tenant event protection: %w", ctx.Err())
		case <-window.C:
			return nil, fmt.Errorf("bootstrap: tenant event protection stayed busy for 30s: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// hostAssistantKeyLifetime is how long an assistant key made on the host lasts when the
// command names no lifetime.
const hostAssistantKeyLifetime = 90 * 24 * time.Hour

// shapeHostAssistantKey fills in what a key for an assistant always has: a name of its
// own, an end, and read scopes unless the command names others.
func shapeHostAssistantKey(cfg *config.Config, opts *TokenCreateOptions) error {
	if opts.Subject = auth.AssistantSubject(opts.Subject); opts.Subject == "" {
		return errors.New("bootstrap: a key for an assistant needs --subject, a short name for the assistant such as chat")
	}
	if opts.AuthorityID != "" || opts.ProfileName != "" {
		return errors.New("bootstrap: a key for an assistant takes no authority or rule limit")
	}
	if len(opts.Scopes) == 0 {
		opts.Scopes = assistant.ReadScopes()
	}
	if opts.ExpiresIn == 0 {
		limit, err := cfg.Auth.APITokens.MaxLifetimeValue()
		if err != nil {
			return fmt.Errorf("bootstrap: %w", err)
		}
		opts.ExpiresIn = hostAssistantKeyLifetime
		if limit > 0 && limit < opts.ExpiresIn {
			opts.ExpiresIn = limit
		}
	}
	return nil
}

// mintHostCredential records the access key or the assistant key that a host command asks for.
func mintHostCredential(ctx context.Context, st *store.Store, orch *orchestrator.Orchestrator, command bootstrapTokenCommand) ([]byte, error) {
	if !command.Assistant {
		_, raw, err := orch.CreateLimitedAPIToken(ctx, command.TenantID, command.Subject, command.Scopes, command.expiresAt,
			orchestrator.APITokenLimit{AuthorityID: command.AuthorityID, ProfileName: command.ProfileName})
		return raw, err
	}
	if command.OwnerID != "" {
		if _, err := uuid.Parse(command.OwnerID); err != nil {
			return nil, errors.New("--owner takes the ID of an owner")
		}
		if _, err := st.GetOwner(ctx, command.TenantID, command.OwnerID); err != nil {
			return nil, fmt.Errorf("--owner names no owner of this workspace: %w", err)
		}
	}
	_, raw, err := orch.CreateAssistantKey(ctx, command.TenantID, command.Subject, command.Scopes, command.expiresAt, command.OwnerID)
	return raw, err
}

// discardWriter is an io.Writer that drops everything written to it. It backs the
// bootstrap's quiet logger so datastore startup chatter never competes with the
// single token line on stdout.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// demoAgentToken supplies only the permission to enroll a host. It never starts
// another database, registers a tenant, or guesses between organizations.
func (s *Server) demoAgentToken(ctx context.Context, cfg *config.Config) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		id, count, err := s.store.SoleTenantID(ctx)
		if err != nil {
			return nil, err
		}
		if count > 1 {
			return nil, errors.New("set TRSTCTL_DEMO_API_TOKEN for the intended organization on a multi-tenant installation")
		}
		if count == 1 {
			limit, err := cfg.Auth.APITokens.MaxLifetimeValue()
			if err != nil {
				return nil, err
			}
			ttl := time.Minute
			if limit > 0 && limit < ttl {
				ttl = limit
			}
			if _, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, s.log, s.store, id); err != nil {
				return nil, fmt.Errorf("verify demo organization: %w", err)
			}
			command, err := prepareBootstrapToken(cfg, TokenCreateOptions{
				TenantID: id, Subject: "demo-bootstrap", Scopes: []string{string(authz.AgentsWrite)}, ExpiresIn: ttl,
			})
			if err != nil {
				return nil, err
			}
			return mintBootstrapToken(ctx, s.store, s.orch, command, false)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for the first organization: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

// signerLicenseConfig is the configuration for a command that starts a signer
// of its own. The signer checks a configured license against this
// installation's ID, which startup reads from the database; without it every
// such command failed on a licensed installation ("installation id is
// required"). A database that has no ID yet, such as the target of a restore,
// has no licensed state either, so its signer starts without the license.
func signerLicenseConfig(ctx context.Context, cfg *config.Config, st *store.Store) *config.Config {
	if strings.TrimSpace(cfg.License.File) == "" || strings.TrimSpace(cfg.License.InstallID) != "" {
		return cfg
	}
	copied := *cfg
	if identity, err := st.InstallationIdentity(ctx); err == nil && identity.InstallID != "" {
		copied.License.InstallID = identity.InstallID
	} else {
		copied.License.File = ""
	}
	return &copied
}
