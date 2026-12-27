// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authmethod"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/leaseworker"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/pkisecret"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/rotation"
	"trstctl.com/trstctl/internal/secretsdk"
	"trstctl.com/trstctl/internal/secretsync"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
	"trstctl.com/trstctl/internal/tenantseal"
	"trstctl.com/trstctl/internal/usage"
)

// This file is the SERVED secrets/identity surface (GAP-006 / EXC-WIRE secrets):
// it mounts the five previously library-only frameworks on the running binary's
// authenticated, tenant-scoped REST API:
//
//   - secretsdk + the secret store: CRUD + rotation of an application secret, sealed
//     at rest (internal/crypto/seal, AN-8) under RLS (AN-1), event-sourced (AN-2),
//     read through a secretsdk.Client so the served read path is the SDK's
//     fail-safe/caching fetch, not a bespoke query (F64).
//   - secretshare (F60): a durable one-time self-destructing share — create returns a
//     bearer token out-of-band; PostgreSQL stores only SHA-256(token) plus a sealed
//     payload; redeem returns the secret exactly once and deletes the row. Audit
//     events carry a non-secret share id + token hash, never the token itself.
//   - pkisecret (F67): a dynamic PKI secret — issue a short-lived cert AND its leaf
//     private key as a PEM bundle (the GAP-004 fix), recorded on the served
//     revocation pipeline (the GAP-005 RevocationSink) so a later revoke actually
//     stops it validating.
//   - authmethod (F58): the machine-login framework — a workload presents a token
//     credential and receives a scoped, audited, tenant-scoped session.
//
// Every value-returning route returns the secret ONLY to the authenticated,
// authorized caller as its design intends; nothing here logs a secret or puts it in
// an event payload (AN-8). Mutations run through the standard mutate() path, so they
// are idempotent (AN-5) and the tenant is the authenticated principal's, never a
// request header (AN-1).

// SecretsBackend is the dependency set the served secrets surface needs. The server
// builds it (wiring the KEK, store, event log, and the issuing CA signer) and hands
// it in via WithSecrets, so the api package owns the surface while the composition
// stays in internal/server.
type SecretsBackend struct {
	// TenantCrypto resolves the authenticated tenant's deployment or independent
	// key domain under the shared PostgreSQL fence. Production always wires it;
	// it is the wall that makes an opted-in tenant fail closed while sealed.
	TenantCrypto tenantseal.Access
	// KEK is the legacy embed/test fallback for compositions that do not serve
	// tenant key-domain lifecycle. The default binary never uses it directly for
	// tenant secret values because buildRunDeps always supplies TenantCrypto.
	KEK seal.KeyWrapper
	// CommandMAC computes server-keyed, domain-separated request/command evidence
	// without exposing its key. Exact application-secret mutations fail closed when
	// this is absent; a caller-controlled Idempotency-Key is never a MAC key.
	CommandMAC func(domain, material []byte) ([]byte, error)
	// Store is the relational backing for the secret store (sealed rows) and the
	// pkisecret revocation records, all under RLS (AN-1). Required.
	Store *store.Store
	// DeletedRetention is how long a deleted secret is kept, sealed with its
	// version history, so it can be restored (A236-L4). Zero keeps none: a
	// deletion purges the tombstone it leaves at once.
	DeletedRetention time.Duration
	// EventLog is the source of truth for served application-secret mutations.
	// The projector consumes exact approval authority beside the sealed store
	// update; nil keeps bare embedders on the legacy non-approval path only.
	EventLog *events.Log
	// Projector is the caught-up production projector, including protected
	// receipt custody and canonical event validation for secret mutations.
	Projector *projections.Projector
	// Audit records secret/share/login events to the AN-2 event log. A Nop is
	// acceptable for a bare embed; the served path wires the log-backed one.
	Audit auditsink.Auditor
	// CA resolves the issuing CA (its cert DER and the signer-backed DigestSigner whose
	// key lives in the out-of-process signer, AN-4) at request time, backing the
	// dynamic PKI secret. It is a resolver, not a value, because the control plane
	// provisions the CA AFTER the API is constructed; resolving lazily lets the secrets
	// surface be wired at API-build time and still reach the CA once it exists. When it
	// returns a nil signer (no CA provisioned), the pkisecret route reports issuance
	// unavailable (fail closed), matching the rest of the served issuance path. Nil
	// (the field itself) also means no dynamic PKI secret.
	CA func() (certDER []byte, signer crypto.DigestSigner)
	// RevocationPointers returns the served leaf profile's CRL distribution
	// points, AIA URLs and policy OIDs for one tenant (N0103), so a PKI-secret leaf points
	// at the same revocation services as every other served leaf. Nil leaves
	// the leaf without them.
	RevocationPointers func(tenantID string) crypto.LeafProfile
	// RevocationSink records issued/revoked dynamic-secret serials on the served
	// revocation pipeline (store-backed CRL/OCSP + ca.certificate.revoked event), so a
	// revoked pkisecret cert stops validating (GAP-005). Optional; nil falls back to
	// pkisecret's in-memory liveness set.
	RevocationSink pkisecret.RevocationSink
	// CAID is the issuing CA id the revocation records are scoped under (AN-1).
	CAID string
	// PKIRules judges and signs a PKI request under a certificate rule, with the
	// code that every other issuance uses. Without it an organization that has
	// certificate rules gets no PKI secret.
	PKIRules PKIRuleEngine
	// TenantDNSNamespaces are deployment-owned platform-CA name grants. The
	// secrets PKI provider checks these before signing; tenant-written profiles
	// cannot widen them.
	TenantDNSNamespaces tenantnames.Grants
	// AuthSecret is the HMAC key the served machine-login token method verifies
	// against (authmethod.TokenMethod). When empty, the login route reports the method
	// is not configured unless MachineAuthMethods contributes another method. It is
	// []byte and never logged (AN-8).
	AuthSecret []byte
	// AuthTokenTenantID pins the builtin shared-secret token authority to one
	// tenant. A deployment-wide verifier without this pin would let an authority
	// holder mint a credential for a neighboring tenant. Empty disables the
	// builtin token method.
	AuthTokenTenantID string
	// AuthTokenScopes are the exact permissions granted by the tenant-pinned
	// builtin token method. Empty disables that method rather than minting an inert
	// or accidentally over-privileged session.
	AuthTokenScopes []string
	// MachineAuthMethods returns tenant-scoped workload login methods such as
	// Kubernetes SAT, AWS IAM, GCP, Azure, generic OIDC, and generic JWT. The factory
	// is called per request with the X-Tenant-ID lookup hint, and each returned method
	// must verify that tenant binding itself (AN-1).
	MachineAuthMethods func(tenantID string) []authmethod.Method
	// SessionTTL bounds a machine-login session; zero selects one hour.
	SessionTTL time.Duration
	// DynamicProviders are the configured dynamic-secret backends exposed by the
	// served lease API (F65). Empty means the API is mounted but lease issuance fails
	// closed with 503.
	DynamicProviders []dynsecret.Provider
	// DynamicProvidersForTenant is the production resolver. It prevents one
	// tenant's configured upstream authority from appearing in another tenant's
	// lease engine. DynamicProviders remains only as an embed/test compatibility
	// seam and is used when this resolver is nil.
	DynamicProvidersForTenant func(tenantID string) []dynsecret.Provider
	// DynamicLifecycleForTenant supplies the restart-safe production lifecycle.
	// When nil, the API constructs the reference in-memory Engine for embedders and
	// tests from DynamicProviders.
	DynamicLifecycleForTenant func(tenantID string) (dynsecret.Lifecycle, error)
	// DynamicLifecycleTenantIDs enumerates configured tenants so the restart-time
	// expiry worker recovers durable leases before a tenant sends a new request.
	DynamicLifecycleTenantIDs func() []string
	// DynamicRevokeQueue returns the tenant-scoped durable revocation queue. The
	// server wires this to the PostgreSQL outbox; embedders may supply their own.
	DynamicRevokeQueue func(tenantID string) dynsecret.RevokeQueue
	// DynamicLeaseWorkerInterval controls the served leaseworker cadence. Zero uses
	// the leaseworker default.
	DynamicLeaseWorkerInterval time.Duration
	// AWSHoneyAccountsForTenant exposes only non-secret, operator-owned AWS
	// account topology. Its hidden IAM provider runs through the durable lease
	// outbox and is never exposed by the generic dynamic-secret API.
	AWSHoneyAccountsForTenant func(tenantID string) []AWSHoneyAccount
	// SecretRotators retain configured static-credential engines for compatibility
	// and future durable workers. The HTTP route refuses them before invocation until
	// an independently recoverable phase receiver exists.
	SecretRotators map[string]rotation.Rotator
	// SecretSyncTargets are the configured outbound secret-sync targets exposed by
	// POST /api/v1/secrets/syncs (F68). Empty means the route is mounted but fails
	// closed with 503.
	SecretSyncTargets map[string]*secretsync.Target
	// SecretSyncTargetsForTenant is the production resolver. Target names and
	// credentials are tenant-bound; the legacy static map is used only when this
	// resolver is nil.
	SecretSyncTargetsForTenant func(tenantID string) map[string]*secretsync.Target
	// QueueSecretSync is the production event+sealed-outbox command. It returns
	// after durable enqueue; the process-wide outbox worker performs the external
	// write. Nil makes the served mutation fail closed: every HTTP command must
	// create the event-backed job/order pair enforced by migration 0153.
	QueueSecretSync func(ctx context.Context, tenantID, secretName string, secretVersion int, target, remoteKey, idempotencyKey, requestBinding string, value []byte) error
	// WhoChangedSecret says who last wrote a key at a target since a time, from
	// the account's trail where one is read, or "".
	WhoChangedSecret func(ctx context.Context, tenantID, target, remoteKey string, since time.Time) string
	// ReconcileSecretSync resolves one sync command whose receiver outcome is
	// unproven: it reads the receiver back where the target can, or records an
	// operator's attestation where it cannot. It never sends the value again.
	ReconcileSecretSync func(ctx context.Context, tenantID, jobID string, operatorVerified bool, observed, actor string) (SecretSyncReconcileOutcome, error)
	// SecretScanner invokes the configured code/CI secret scanner. The served binary
	// wires this to a Gitleaks subprocess runner; nil leaves POST /secrets/scans
	// fail-closed while the rest of the secrets surface remains available.
	SecretScanner SecretScanner
}

// secretsService is the assembled served secrets surface. It owns the per-request
// construction of the tenant-scoped frameworks (AN-1) and the dynamic lease engines.
// One-time share links are durable rows in PostgreSQL, not process memory, so valid
// shares survive an API restart.
type secretsService struct {
	be        SecretsBackend
	deadlines *leaseDeadlines

	mu     sync.Mutex
	leases map[string]dynsecret.Lifecycle // tenant -> dynamic lease lifecycle
}

func (s *secretsService) dynamicProviders(tenantID string) []dynsecret.Provider {
	if s.be.DynamicProvidersForTenant != nil {
		return s.be.DynamicProvidersForTenant(tenantID)
	}
	return append([]dynsecret.Provider(nil), s.be.DynamicProviders...)
}

func (s *secretsService) syncTargets(tenantID string) map[string]*secretsync.Target {
	if s.be.SecretSyncTargetsForTenant != nil {
		return s.be.SecretSyncTargetsForTenant(tenantID)
	}
	out := make(map[string]*secretsync.Target, len(s.be.SecretSyncTargets))
	for id, target := range s.be.SecretSyncTargets {
		out[id] = target
	}
	return out
}

func (s *secretsService) withTenantCipher(ctx context.Context, tenantID string, fn func(tenantseal.Cipher) error) error {
	if cipher, ok := ctx.Value(tenantCipherCtxKey).(tenantseal.Cipher); ok {
		return fn(cipher)
	}
	if s.be.TenantCrypto != nil {
		return s.be.TenantCrypto.WithTenant(ctx, tenantID, fn)
	}
	if s.be.KEK == nil {
		return errors.New("api: tenant cryptographic access is not configured")
	}
	return fn(legacySecretsCipher{wrapper: s.be.KEK})
}

// guardTenantCrypto holds one shared tenant-domain fence across the complete
// authenticated secrets request, including its store work and idempotency-result
// commit. A concurrent seal therefore either waits for this request to finish or
// rejects the request before its handler can observe or mutate tenant state.
func (a *API) guardTenantCrypto(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.tenantCrypto == nil {
			next(w, r)
			return
		}
		tenantID, ok := a.tenant(r)
		if !ok {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		err := a.tenantCrypto.WithTenant(r.Context(), tenantID, func(cipher tenantseal.Cipher) error {
			ctx, end := tenantseal.HoldCipher(r.Context(), a.tenantCrypto, tenantID, cipher)
			defer end()
			next(w, r.WithContext(context.WithValue(ctx, tenantCipherCtxKey, cipher)))
			return nil
		})
		if err != nil {
			a.writeError(w, err)
		}
	}
}

// keyDomainAhead says that the request holds the key domain as guardTenantCrypto does, so that
// admitting it takes the lock along.
func keyDomainAhead(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		next(w, r.WithContext(store.WithKeyDomainAhead(r.Context())))
	}
}

func (s *secretsService) seal(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error) {
	var sealed []byte
	err := s.withTenantCipher(ctx, tenantID, func(cipher tenantseal.Cipher) (err error) {
		sealed, err = cipher.Seal(plaintext, aad)
		return err
	})
	if err != nil {
		secret.Wipe(sealed)
		return nil, err
	}
	return sealed, err
}

func (s *secretsService) open(ctx context.Context, tenantID string, container, aad []byte) ([]byte, error) {
	var plaintext []byte
	err := s.withTenantCipher(ctx, tenantID, func(cipher tenantseal.Cipher) (err error) {
		plaintext, err = cipher.Open(container, aad)
		return err
	})
	if err != nil {
		secret.Wipe(plaintext)
		return nil, err
	}
	return plaintext, err
}

type legacySecretsCipher struct{ wrapper seal.KeyWrapper }

func (c legacySecretsCipher) Seal(plaintext, aad []byte) ([]byte, error) {
	return seal.Seal(c.wrapper, plaintext, aad)
}

func (c legacySecretsCipher) Open(container, aad []byte) ([]byte, error) {
	return seal.Open(c.wrapper, container, aad)
}

// WithSecrets mounts the served secrets/identity surface (GAP-006). The KEK, store,
// and audit sink are required; the issuing CA + auth secret are optional and gate
// their sub-features. When unset, the /api/v1/secrets/* routes fail closed with a
// clear "not enabled" problem.
func WithSecrets(be SecretsBackend) Option {
	return func(c *config) {
		c.secrets = &secretsService{
			be: be, leases: map[string]dynsecret.Lifecycle{}, deadlines: newLeaseDeadlines(),
		}
		if c.tenantCrypto == nil {
			c.tenantCrypto = be.TenantCrypto
		}
	}
}

// SecretsServed reports whether the served secrets surface is wired (WithSecrets was
// given). It is the GAP-006 wiring assertion the acceptance test consults.
func (a *API) SecretsServed() bool { return a.secrets != nil }

// RunDynamicLeaseWorker runs the served dynamic-secret leaseworker until ctx is
// canceled. server.Run starts this alongside the other bounded background workers;
// tests call it directly against the assembled server.
func (a *API) RunDynamicLeaseWorker(ctx context.Context) {
	interval := 30 * time.Second
	if a.secrets != nil && a.secrets.be.DynamicLeaseWorkerInterval > 0 {
		interval = a.secrets.be.DynamicLeaseWorkerInterval
	}
	apiTokenWorker := leaseworker.New(apiTokenLeaseEngine{orch: a.orch}, interval)
	var deadlines *leaseDeadlines
	var changed <-chan struct{}
	if a.secrets != nil {
		deadlines = a.secrets.deadlines
		if deadlines != nil {
			changed = deadlines.changed
		}
		a.secrets.tickDynamicLeases(ctx)
	}
	// Keep the periodic sweep for peer writes, missed wakes and API tokens.
	t := time.NewTicker(interval)
	defer t.Stop()
	alarm := time.NewTimer(interval)
	alarm.Stop()
	defer alarm.Stop()
	for {
		var due <-chan time.Time
		if deadlines != nil {
			if at := deadlines.next(); !at.IsZero() {
				alarm.Reset(time.Until(at))
				due = alarm.C
			}
		}
		select {
		case <-changed:
			continue
		case <-due:
			for _, tenant := range deadlines.ready(time.Now()) {
				if ctx.Err() != nil {
					break
				}
				engine, err := a.secrets.dynamicLeaseEngine(tenant)
				if err != nil {
					deadlines.offer(tenant, time.Now().Add(time.Second))
					continue
				}
				a.secrets.tickDynamicLease(ctx, tenant, engine)
			}
		case <-ctx.Done():
			if a.secrets != nil {
				for _, engine := range a.secrets.dynamicLeaseEngines() {
					_, _ = leaseworker.New(engine, interval).Recover(context.Background())
				}
			}
			_, _ = apiTokenWorker.Recover(context.Background())
			return
		case <-t.C:
			if a.secrets != nil {
				a.secrets.tickDynamicLeases(ctx)
			}
			_, _, _ = apiTokenWorker.Tick(ctx)
		}
	}
}

// secretStoreScope is the seal AAD scope binding application secrets in the secret
// store, so a sealed blob cannot be lifted to another row and still open.
const secretStoreScope = "secret-store"

// sealAAD binds a sealed application-secret blob to (tenant, name) so it cannot be
// moved to another tenant/name and still decrypt (AN-8).
func sealAAD(tenantID, name string) []byte {
	return []byte(tenantID + "/" + secretStoreScope + "/" + name)
}

// SecretStoreAAD binds a stored secret's sealed value to its tenant and name.
func SecretStoreAAD(tenantID, name string) []byte { return sealAAD(tenantID, name) }

// ---- secret store: CRUD + rotation -----------------------------------------

type secretWriteRequest struct {
	Name    string          `json:"name"`
	OwnerID string          `json:"owner_id,omitempty"`
	Value   secretJSONBytes `json:"value"`
}

type secretImportRequest struct {
	Prefix string                     `json:"prefix"`
	Values map[string]secretJSONBytes `json:"values"`
}

// secretMetaResponse is the metadata view of a secret. It NEVER carries the value —
// a create/rotate/list reply discloses only name + version + timestamps, so a secret
// value is returned exclusively by an explicit read (AN-8).
type secretMetaResponse struct {
	Name      string    `json:"name"`
	OwnerID   string    `json:"owner_id,omitempty"`
	Version   int       `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// Environment is the project environment the name belongs to
	// ("<project>/<environment>/..."), empty for a name outside the projects.
	Environment string `json:"environment,omitempty"`
}

func toSecretMeta(s store.Secret) secretMetaResponse {
	return secretMetaResponse{Name: s.Name, OwnerID: s.OwnerID, Version: s.Version, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt}
}

// secretValueResponse is the read view: the value is returned only here, only to the
// authorized caller — the one place a stored secret leaves the boundary by design.
type secretValueResponse struct {
	Name    string          `json:"name"`
	Value   secretJSONBytes `json:"value"`
	Version int             `json:"version"`
}

func (r secretValueResponse) wipeSecrets() { r.Value.wipe() }

type secretRecoverRequest struct {
	// At recovers the version that was current at that time; Version recovers
	// that version. Exactly one is given.
	At      time.Time `json:"at,omitempty"`
	Version int       `json:"version,omitempty"`
}

type secretRotationRequest struct {
	Provider   string `json:"provider"`
	Key        string `json:"key"`
	OldRef     string `json:"old_ref"`
	Target     string `json:"target,omitempty"`
	RemoteKey  string `json:"remote_key,omitempty"`
	TTLSeconds *int   `json:"ttl_seconds,omitempty"`
	// Consumers and RetireAfterSeconds are a static rotation's retirement gate
	// (A240): retire once every named consumer reports the new version
	// verified, or at the approved deadline after verification.
	Consumers          []string `json:"consumers,omitempty"`
	RetireAfterSeconds int      `json:"retire_after_seconds,omitempty"`
	// AcknowledgeSinglePhase accepts a provider that invalidates the current
	// credential when it issues the next (A240).
	AcknowledgeSinglePhase bool `json:"acknowledge_single_phase,omitempty"`
	// AcceptValueFormChange accepts that a static rotation writes the secret's
	// value in another form than the current one (a bare password becomes a
	// connection URL).
	AcceptValueFormChange bool `json:"accept_value_form_change,omitempty"`
}

type secretRotationPreviewResponse struct {
	RotationPhase      string `json:"rotation_phase,omitempty"`
	Capability         string `json:"capability"`
	Ready              bool   `json:"ready"`
	EffectFree         bool   `json:"effect_free"`
	Provider           string `json:"provider"`
	Key                string `json:"key"`
	OldRef             string `json:"old_ref"`
	Target             string `json:"target,omitempty"`
	RemoteKey          string `json:"remote_key,omitempty"`
	CurrentVersion     int    `json:"current_version,omitempty"`
	NextVersion        int    `json:"next_version,omitempty"`
	RequiredPermission string `json:"required_permission"`
	RequestFingerprint string `json:"request_fingerprint"`
	// The forms of the current value and of the value the rotation writes,
	// and a plain description of the new one; no secret is shown.
	CurrentValueForm       string   `json:"current_value_form,omitempty"`
	NewValueForm           string   `json:"new_value_form,omitempty"`
	NewValueDescription    string   `json:"new_value_description,omitempty"`
	ValueFormChange        bool     `json:"value_form_change"`
	Blockers               []string `json:"blockers"`
	PreviewWrites          []string `json:"preview_writes"`
	PreviewExternalEffects []string `json:"preview_external_effects"`
	ExecuteWrites          []string `json:"execute_writes"`
	ExecuteExternalEffects []string `json:"execute_external_effects"`
	RecoverySteps          []string `json:"recovery_steps"`
	DataHandling           string   `json:"secret_data_handling"`
}

type secretRotationResponse struct {
	Key               string `json:"key"`
	OldRef            string `json:"old_ref"`
	NewRef            string `json:"new_ref"`
	Completed         bool   `json:"completed"`
	Queued            bool   `json:"queued"`
	RolledBack        bool   `json:"rolled_back"`
	RollbackAttempted bool   `json:"rollback_attempted"`
	RollbackFailed    bool   `json:"rollback_failed"`
	RollbackError     string `json:"rollback_error,omitempty"`
	FailedPhase       string `json:"failed_phase,omitempty"`
	Error             string `json:"error,omitempty"`
	// CommandID and Phase identify a durable static-provider rotation command;
	// GET /api/v1/secrets/rotations/{id} follows it to its terminal phase.
	CommandID string `json:"command_id,omitempty"`
	Phase     string `json:"phase,omitempty"`
}

type secretRotationScheduleRequest struct {
	Name                   string     `json:"name"`
	Provider               string     `json:"provider"`
	Key                    string     `json:"key"`
	OldRef                 string     `json:"old_ref"`
	IntervalSeconds        int        `json:"interval_seconds"`
	Enabled                *bool      `json:"enabled"`
	NextRunAt              *time.Time `json:"next_run_at,omitempty"`
	Consumers              []string   `json:"consumers,omitempty"`
	RetireAfterSeconds     int        `json:"retire_after_seconds,omitempty"`
	AcknowledgeSinglePhase bool       `json:"acknowledge_single_phase,omitempty"`
	AcceptValueFormChange  bool       `json:"accept_value_form_change,omitempty"`
	// TTLSeconds is the lease lifetime each scheduled dynamic-lease rotation
	// issues (A201-L1); required for dynamic-lease:<provider>, refused otherwise.
	TTLSeconds *int `json:"ttl_seconds,omitempty"`
}

type secretRotationScheduleResponse struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	Name            string     `json:"name"`
	Provider        string     `json:"provider"`
	Key             string     `json:"key"`
	OldRef          string     `json:"old_ref"`
	IntervalSeconds int        `json:"interval_seconds"`
	Enabled         bool       `json:"enabled"`
	NextRunAt       time.Time  `json:"next_run_at"`
	RetiredAt       *time.Time `json:"retired_at,omitempty"`
	LastRunID       *string    `json:"last_run_id,omitempty"`
	LastRunAt       *time.Time `json:"last_run_at,omitempty"`
	LastRunStatus   string     `json:"last_run_status"`
	LastNewRef      string     `json:"last_new_ref,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	// The retirement gate every static command this schedule queues carries.
	Consumers               []string `json:"consumers,omitempty"`
	RetireAfterSeconds      int      `json:"retire_after_seconds,omitempty"`
	SinglePhaseAcknowledged bool     `json:"single_phase_acknowledged,omitempty"`
	ValueFormAccepted       bool     `json:"value_form_accepted,omitempty"`
	// TTLSeconds is the lease lifetime of a dynamic-lease schedule (A201-L1).
	TTLSeconds int       `json:"ttl_seconds,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type secretRotationScheduleRunResponse struct {
	ScheduleID string                 `json:"schedule_id"`
	RunID      string                 `json:"run_id"`
	DueAt      time.Time              `json:"due_at"`
	Status     string                 `json:"status"`
	Rotation   secretRotationResponse `json:"rotation"`
	Error      string                 `json:"error,omitempty"`
	RanAt      time.Time              `json:"ran_at"`
	Reconciled bool                   `json:"reconciled"`
}

type secretRotationDueRunResponse struct {
	Ran              int                                      `json:"ran"`
	Scanned          int                                      `json:"scanned"`
	Runs             []secretRotationScheduleRunResponse      `json:"runs"`
	Deferred         []secretRotationScheduleDeferredResponse `json:"deferred"`
	RunLimitReached  bool                                     `json:"run_limit_reached"`
	ScanLimitReached bool                                     `json:"scan_limit_reached"`
	Complete         bool                                     `json:"complete"`
	Partial          bool                                     `json:"partial"`
	FailedScheduleID string                                   `json:"failed_schedule_id,omitempty"`
	SystemError      string                                   `json:"system_error,omitempty"`
}

type secretRotationScheduleDeferredResponse struct {
	ScheduleID string    `json:"schedule_id"`
	Reason     string    `json:"reason"`
	DueAt      time.Time `json:"due_at"`
	Error      string    `json:"error,omitempty"`
}

func (r dynamicLeaseResponse) wipeSecrets() { r.Credential.wipe() }

// createSecret stores a new application secret (version 1), sealed at rest. The reply
// is metadata only (no value, AN-8). Idempotent (AN-5).
//
//trstctl:mutation
func (a *API) createSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req secretWriteRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	defer req.Value.wipe()
	if req.Name == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "name is required"))
		return
	}
	if len(req.Value) == 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "value is required"))
		return
	}
	if req.OwnerID != "" {
		ownerID, ownerErr := validateOwnerID(req.OwnerID)
		if ownerErr != nil {
			a.writeError(w, ownerErr)
			return
		}
		req.OwnerID = ownerID
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	bindingTenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.requireSecretWrite(r.Context(), bindingTenantID, req.Name); err != nil {
		a.writeError(w, err)
		return
	}
	if req.OwnerID != "" {
		if _, ownerErr := a.store.GetOwner(r.Context(), bindingTenantID, req.OwnerID); ownerErr != nil {
			if store.IsNotFound(ownerErr) {
				a.writeError(w, errStatus(http.StatusBadRequest, "owner_id must identify an owner in this tenant"))
				return
			}
			a.writeError(w, ownerErr)
			return
		}
	}
	keyDigest, requestBinding, err := a.applicationSecretRequestBinding(
		bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(), "create", "native", req.Name, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, idempotencyKey, requestBinding, a.orSettled(req.Name, "create", keyDigest, requestBinding, http.StatusCreated, func(ctx context.Context, tenantID string) (int, any, error) {
		if tenantID != bindingTenantID {
			return 0, nil, errors.New("api: application-secret binding tenant changed")
		}
		return withStoredSecretCreationFence(ctx, tenantID, func(ctx context.Context) (int, any, error) {
			const operation = "create"
			tenantEpoch, epochErr := a.applicationSecretTenantEpoch(ctx, tenantID)
			if epochErr != nil {
				return 0, nil, epochErr
			}
			eventID := applicationSecretMutationEventID(tenantID, tenantEpoch, req.Name, operation, keyDigest)
			if receipt, ok, receiptErr := a.applicationSecretMaterializedResult(
				ctx, tenantID, eventID, requestBinding, req.Name, "create"); receiptErr != nil {
				return 0, nil, applicationSecretMutationError(receiptErr)
			} else if ok {
				return http.StatusCreated, applicationSecretReceiptMeta(receipt), nil
			}
			fence, payload, prepared, fenceErr := a.applicationSecretMutationFence(
				ctx, tenantID, req.Name, operation, eventID, requestBinding)
			if fenceErr != nil {
				return 0, nil, applicationSecretMutationError(fenceErr)
			}
			if !prepared {
				if _, getErr := a.secrets.be.Store.GetSecret(ctx, tenantID, req.Name); getErr == nil {
					return 0, nil, errStatus(http.StatusConflict, "a secret with this name already exists; rotate it instead")
				} else if !errors.Is(getErr, store.ErrSecretNotFound) {
					return 0, nil, getErr
				}
				if err := usage.AllowCreate(ctx, tenantID, usage.MeterSecretsStored); err != nil {
					return 0, nil, err
				}
				commandKeyDigest, commandEvidence, commandErr := a.applicationSecretCommandEvidence(tenantID, idempotencyKey, canonicalApplicationSecretCommand{
					Domain: "trstctl.api.application-secret-command.v2", TenantEpoch: tenantEpoch, Action: "create",
					Name: req.Name, OwnerID: req.OwnerID, Surface: "native", ResultVersion: 1, Value: []byte(req.Value),
				})
				if commandErr != nil {
					return 0, nil, commandErr
				}
				if commandKeyDigest != keyDigest {
					return 0, nil, errors.New("api: application-secret idempotency digest changed")
				}
				sealed, sealErr := a.secrets.seal(ctx, tenantID, []byte(req.Value), sealAAD(tenantID, req.Name))
				if sealErr != nil {
					return 0, nil, sealErr
				}
				payload = projections.ApplicationSecretMutation{
					TenantEpoch: tenantEpoch, Action: "create", Name: req.Name, OwnerID: req.OwnerID, ResultVersion: 1, Sealed: sealed,
					IdempotencyKeyDigest: keyDigest, RequestBinding: requestBinding,
					CommandEvidence: commandEvidence, Surface: "native",
				}
				fence, payload, fenceErr = a.claimApplicationSecretMutationFence(ctx, tenantID, req.Name,
					operation, eventID, projections.EventApplicationSecretCreated, requestBinding, payload)
				if fenceErr != nil {
					return 0, nil, applicationSecretMutationError(fenceErr)
				}
			}
			if fence.EventTime.IsZero() {
				fence, fenceErr = a.secrets.be.Store.FinalizeApplicationSecretMutationFence(
					ctx, tenantID, req.Name, eventID, nil, time.Now().UTC())
				if fenceErr != nil {
					if receipt, ok, retiredErr := a.applicationSecretResultAfterFenceRetired(
						ctx, tenantID, eventID, requestBinding, req.Name, operation, fenceErr); retiredErr != nil {
						return 0, nil, retiredErr
					} else if ok {
						return http.StatusCreated, applicationSecretReceiptMeta(receipt), nil
					}
					return 0, nil, applicationSecretMutationError(fenceErr)
				}
			}
			if _, _, appendErr := a.appendAndProjectApplicationSecretMutation(ctx, tenantID, fence, payload, prepared); appendErr != nil {
				if receipt, ok, retiredErr := a.applicationSecretResultAfterFenceRetired(
					ctx, tenantID, eventID, requestBinding, req.Name, operation, appendErr); retiredErr != nil {
					return 0, nil, retiredErr
				} else if ok {
					return http.StatusCreated, applicationSecretReceiptMeta(receipt), nil
				}
				return 0, nil, applicationSecretMutationError(appendErr)
			}
			rec, getErr := a.secrets.be.Store.GetSecret(ctx, tenantID, req.Name)
			if getErr != nil {
				return 0, nil, getErr
			}
			a.auditSecretVersion(ctx, tenantID, rec, nil)
			return http.StatusCreated, toSecretMeta(rec), nil
		})
	}))
}

// The Provider edition supplies a cross-replica PostgreSQL lock. Core builds
// execute the callback directly. The lock covers the admission count, durable
// command claim, event append, and projection so two first writes cannot use
// the same last slot. Exact receipt/fence replays run inside it but skip the cap.
func withStoredSecretCreationFence(
	ctx context.Context, tenantID string,
	fn func(context.Context) (int, any, error),
) (int, any, error) {
	var status int
	var body any
	err := usage.WithCreationFence(ctx, tenantID, usage.MeterSecretsStored, func(work context.Context) error {
		var err error
		status, body, err = fn(work)
		return err
	})
	return status, body, err
}

// getSecret reads a stored secret's value through a secretsdk.Client (F64), so the
// served read is the SDK's fail-safe fetch path. The value is returned only here.
func (a *API) getSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	name := r.PathValue("name")
	if a.writeSecretScopeError(w, a.requireSecretReadNoted(r, tenantID, name)) {
		return
	}
	if r.URL.Query().Get("resolve") == "true" {
		resolveCtx, opened := withDecoyReadCollector(r.Context())
		value, version, err := a.resolveSecretValue(resolveCtx, tenantID, name, nil)
		if err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeNotFound)
			}
			a.writeSecretReferenceError(w, err)
			return
		}
		if err := a.observeDecoySecretRead(r, tenantID, *opened...); err != nil {
			secret.Wipe(value)
			a.writeError(w, err)
			return
		}
		a.observeMovedSecretRead(r, tenantID, name, version)
		a.observeMigratedSecretRead(r, tenantID, name, version)
		a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeRead)
		resp := secretValueResponse{Name: name, Value: secretJSONBytes(value), Version: version}
		a.writeJSON(w, http.StatusOK, resp)
		secret.Wipe(value)
		return
	}
	// Read through the secretsdk client (F64): the Fetcher unseals the stored blob for
	// THIS tenant; the SDK caches/auto-refreshes and fails safe. Closed after the read
	// so no secret lingers (AN-8).
	//
	// The version is the one the returned value was unsealed from. Reading it
	// again raced a rotation's cutover and paired version N with N-1's value,
	// which a consumer then reported as adopted, and the retirement gate
	// retired the credential it was still using (A240). A fresh client fetches
	// exactly once.
	version := 0
	client := secretsdk.New(a.secrets.secretFetcher(tenantID, func(fetched int) { version = fetched }), secretsdk.WithTenant(tenantID))
	defer client.Close()
	value, err := client.Get(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrSecretNotFound) {
			a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeNotFound)
			a.writeProblem(w, problem.New(http.StatusNotFound, "no such secret"))
			return
		}
		a.writeError(w, err)
		return
	}
	if err := a.observeDecoySecretRead(r, tenantID, name); err != nil {
		secret.Wipe(value)
		a.writeError(w, err)
		return
	}
	a.observeMovedSecretRead(r, tenantID, name, version)
	a.observeMigratedSecretRead(r, tenantID, name, version)
	a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeRead)
	resp := secretValueResponse{Name: name, Value: secretJSONBytes(value), Version: version}
	a.writeJSON(w, http.StatusOK, resp)
	secret.Wipe(value)
}

// getSecretVersion reads one historical sealed version through the same explicit
// value-returning path as getSecret. It never lists values and never crosses tenant
// boundaries; the version row is tenant-RLS-scoped in PostgreSQL.
func (a *API) getSecretVersion(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	name := r.PathValue("name")
	if a.writeSecretScopeError(w, a.requireSecretReadNoted(r, tenantID, name)) {
		return
	}
	if r.URL.Query().Get("version") == "" {
		a.listSecretHistory(w, r, tenantID, name)
		return
	}
	version, err := strconv.Atoi(r.URL.Query().Get("version"))
	if err != nil || version <= 0 {
		a.writeProblem(w, problem.New(http.StatusBadRequest, "version query parameter must be a positive integer"))
		return
	}
	rec, err := a.secrets.be.Store.GetSecretVersion(r.Context(), tenantID, name, version)
	if err != nil {
		if errors.Is(err, store.ErrSecretNotFound) {
			a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeNotFound)
			a.writeProblem(w, problem.New(http.StatusNotFound, "no such secret version"))
			return
		}
		a.writeError(w, err)
		return
	}
	value, err := a.secrets.open(r.Context(), tenantID, rec.Sealed, sealAAD(tenantID, name))
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.observeDecoySecretRead(r, tenantID, name); err != nil {
		secret.Wipe(value)
		a.writeError(w, err)
		return
	}
	a.observeMovedSecretRead(r, tenantID, name, rec.Version)
	a.observeMigratedSecretRead(r, tenantID, name, rec.Version)
	a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeRead)
	resp := secretValueResponse{Name: name, Value: secretJSONBytes(value), Version: rec.Version}
	a.writeJSON(w, http.StatusOK, resp)
	secret.Wipe(value)
}

// rotateSecret replaces a stored secret's value and bumps its version. The reply is
// metadata only (no value, AN-8). Idempotent (AN-5).
//
//trstctl:mutation
func (a *API) rotateSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	name := r.PathValue("name")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req secretWriteRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	defer req.Value.wipe()
	if len(req.Value) == 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "value is required"))
		return
	}
	a.rotateApplicationSecret(w, r, name, idempotencyKey, req)
}

// rotateApplicationSecret writes req.Value as the next version of secret name,
// as PUT /api/v1/secrets/store/{name} does: the caller's write access to the
// name (restricted environments included), the request binding, the mutation
// fence and the event. A TOTP provider's seed replacement (A239-L5) writes
// its seed reference through it too.
func (a *API) rotateApplicationSecret(w http.ResponseWriter, r *http.Request, name, idempotencyKey string, req secretWriteRequest) {
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	bindingTenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.requireSecretWrite(r.Context(), bindingTenantID, name); err != nil {
		a.writeError(w, err)
		return
	}
	keyDigest, requestBinding, err := a.applicationSecretRequestBinding(
		bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(), "rotate", "native", name, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// The sealed version is one event, and nothing else leaves PostgreSQL before the
	// result is recorded.
	r = r.WithContext(store.LeaveFlushToCompletion(r.Context()))
	a.mutateBound(w, r, idempotencyKey, requestBinding, a.orSettled(name, "rotate", keyDigest, requestBinding, http.StatusOK, func(ctx context.Context, tenantID string) (int, any, error) {
		if tenantID != bindingTenantID {
			return 0, nil, errors.New("api: application-secret binding tenant changed")
		}
		tenantEpoch, epochErr := a.applicationSecretTenantEpoch(ctx, tenantID)
		if epochErr != nil {
			return 0, nil, epochErr
		}
		eventID := applicationSecretMutationEventID(tenantID, tenantEpoch, name, "rotate", keyDigest)
		if receipt, ok, receiptErr := a.applicationSecretMaterializedResult(
			ctx, tenantID, eventID, requestBinding, name, "rotate"); receiptErr != nil {
			return 0, nil, applicationSecretMutationError(receiptErr)
		} else if ok {
			return http.StatusOK, applicationSecretReceiptMeta(receipt), nil
		}
		fence, payload, prepared, err := a.applicationSecretMutationFence(
			ctx, tenantID, name, "rotate", eventID, requestBinding)
		if err != nil {
			return 0, nil, applicationSecretMutationError(err)
		}
		current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
		if err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				return 0, nil, errStatus(http.StatusNotFound, "no such secret")
			}
			return 0, nil, err
		}
		if !prepared {
			commandKeyDigest, commandEvidence, commandErr := a.applicationSecretCommandEvidence(tenantID, idempotencyKey, canonicalApplicationSecretCommand{
				Domain: "trstctl.api.application-secret-command.v2", TenantEpoch: tenantEpoch, Action: "rotate",
				Name: name, Surface: "native", ExpectedVersion: current.Version,
				ResultVersion: current.Version + 1, Value: []byte(req.Value),
			})
			if commandErr != nil {
				return 0, nil, commandErr
			}
			if commandKeyDigest != keyDigest {
				return 0, nil, errors.New("api: application-secret idempotency digest changed")
			}
			sealed, sealErr := a.secrets.seal(ctx, tenantID, []byte(req.Value), sealAAD(tenantID, name))
			if sealErr != nil {
				return 0, nil, sealErr
			}
			payload = projections.ApplicationSecretMutation{
				TenantEpoch: tenantEpoch, Action: "rotate", Name: name, ExpectedVersion: current.Version,
				ResultVersion: current.Version + 1, Sealed: sealed,
				IdempotencyKeyDigest: keyDigest, RequestBinding: requestBinding,
				CommandEvidence: commandEvidence, Surface: "native",
			}
			fence, payload, err = a.claimApplicationSecretMutationFence(ctx, tenantID, name,
				"rotate", eventID, projections.EventApplicationSecretRotated, requestBinding, payload)
			if err != nil {
				return 0, nil, applicationSecretMutationError(err)
			}
		}
		fence, payload, err = a.finalizeApplicationSecretMutationFence(ctx, tenantID, fence, payload)
		if err != nil {
			return 0, nil, applicationSecretMutationError(err)
		}
		event, canonical, err := a.appendAndProjectApplicationSecretMutation(ctx, tenantID, fence, payload, prepared)
		if err != nil {
			if receipt, ok, retiredErr := a.applicationSecretResultAfterFenceRetired(
				ctx, tenantID, eventID, requestBinding, name, "rotate", err); retiredErr != nil {
				return 0, nil, retiredErr
			} else if ok {
				return http.StatusOK, applicationSecretReceiptMeta(receipt), nil
			}
			return 0, nil, applicationSecretMutationError(err)
		}
		rec := applicationSecretResultMeta(current, event, canonical)
		a.auditSecretVersion(ctx, tenantID, rec, nil)
		return http.StatusOK, toSecretMeta(rec), nil
	}))
}

// recoverSecretAt republishes the version that was current at req.At as a new
// current version. The response is metadata only; callers use getSecret to read the
// recovered value deliberately.
//
//trstctl:mutation
func (a *API) recoverSecretAt(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	name := r.PathValue("name")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	var req secretRecoverRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if req.At.IsZero() == (req.Version == 0) || req.Version < 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "give exactly one of at (a time) or version (a positive version number)"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	bindingTenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.requireSecretWrite(r.Context(), bindingTenantID, name); err != nil {
		a.writeError(w, err)
		return
	}
	keyDigest, requestBinding, err := a.applicationSecretRequestBinding(
		bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(), "recover", "native", name, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, idempotencyKey, requestBinding, a.orSettled(name, "recover", keyDigest, requestBinding, http.StatusOK, func(ctx context.Context, tenantID string) (int, any, error) {
		if tenantID != bindingTenantID {
			return 0, nil, errors.New("api: application-secret binding tenant changed")
		}
		tenantEpoch, epochErr := a.applicationSecretTenantEpoch(ctx, tenantID)
		if epochErr != nil {
			return 0, nil, epochErr
		}
		eventID := applicationSecretMutationEventID(tenantID, tenantEpoch, name, "recover", keyDigest)
		if receipt, ok, receiptErr := a.applicationSecretMaterializedResult(
			ctx, tenantID, eventID, requestBinding, name, "recover"); receiptErr != nil {
			return 0, nil, applicationSecretMutationError(receiptErr)
		} else if ok {
			return http.StatusOK, applicationSecretReceiptMeta(receipt), nil
		}
		fence, payload, prepared, err := a.applicationSecretMutationFence(
			ctx, tenantID, name, "recover", eventID, requestBinding)
		if err != nil {
			return 0, nil, applicationSecretMutationError(err)
		}
		current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
		if err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				return 0, nil, errStatus(http.StatusNotFound, "no such secret")
			}
			return 0, nil, err
		}
		if !prepared {
			source, sourceErr := a.recoverySource(ctx, tenantID, name, req)
			if sourceErr != nil {
				if errors.Is(sourceErr, store.ErrSecretNotFound) {
					return 0, nil, errStatus(http.StatusNotFound, "no such secret version")
				}
				return 0, nil, sourceErr
			}
			commandKeyDigest, commandEvidence, commandErr := a.applicationSecretCommandEvidence(tenantID, idempotencyKey, canonicalApplicationSecretCommand{
				Domain: "trstctl.api.application-secret-command.v2", TenantEpoch: tenantEpoch, Action: "recover",
				Name: name, Surface: "native", ExpectedVersion: current.Version,
				ResultVersion: current.Version + 1, RequestedAt: req.At.UTC(),
				SourceVersion: source.Version, SourceWrittenAt: source.WrittenAt.UTC(),
			})
			if commandErr != nil {
				return 0, nil, commandErr
			}
			if commandKeyDigest != keyDigest {
				return 0, nil, errors.New("api: application-secret idempotency digest changed")
			}
			payload = projections.ApplicationSecretMutation{
				TenantEpoch: tenantEpoch, Action: "recover", Name: name, ExpectedVersion: current.Version,
				ResultVersion: current.Version + 1, Sealed: source.Sealed,
				SourceVersion: source.Version, SourceWrittenAt: source.WrittenAt.UTC(),
				IdempotencyKeyDigest: keyDigest, RequestBinding: requestBinding,
				CommandEvidence: commandEvidence, Surface: "native",
			}
			fence, payload, err = a.claimApplicationSecretMutationFence(ctx, tenantID, name,
				"recover", eventID, projections.EventApplicationSecretRecovered, requestBinding, payload)
			if err != nil {
				return 0, nil, applicationSecretMutationError(err)
			}
		}
		fence, payload, err = a.finalizeApplicationSecretMutationFence(ctx, tenantID, fence, payload)
		if err != nil {
			return 0, nil, applicationSecretMutationError(err)
		}
		event, canonical, err := a.appendAndProjectApplicationSecretMutation(ctx, tenantID, fence, payload, prepared)
		if err != nil {
			if receipt, ok, retiredErr := a.applicationSecretResultAfterFenceRetired(
				ctx, tenantID, eventID, requestBinding, name, "recover", err); retiredErr != nil {
				return 0, nil, retiredErr
			} else if ok {
				return http.StatusOK, applicationSecretReceiptMeta(receipt), nil
			}
			return 0, nil, applicationSecretMutationError(err)
		}
		rec := applicationSecretResultMeta(current, event, canonical)
		srcVersion := canonical.SourceVersion
		a.auditSecretVersion(ctx, tenantID, rec, &srcVersion)
		return http.StatusOK, toSecretMeta(rec), nil
	}))
}

// rotateStaticSecret queues a rotation through one metadata-only route: a
// connector delivery, or a durable static-provider (A14) or dynamic-lease
// (A201) command whose worker owns every phase and its compensating actions.
//
//trstctl:mutation
func (a *API) rotateStaticSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	var req secretRotationRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if err := normalizeSecretRotationRequest(&req); err != nil {
		a.writeError(w, err)
		return
	}
	if err := refuseRetirementGateOutsideStatic(req.Provider, req.Consumers, req.RetireAfterSeconds); err != nil {
		a.writeError(w, err)
		return
	}
	if tenantID, ok := a.tenant(r); ok {
		// A235: a rotation writes the secret's next version.
		if err := a.requireSecretWrite(r.Context(), tenantID, req.Key); err != nil {
			a.writeError(w, err)
			return
		}
		if isStaticSecretRotation(req.Provider) {
			if err := a.requireStaticRotationProviderWrite(r.Context(), tenantID, req.Provider); err != nil {
				a.writeError(w, err)
				return
			}
		}
	}
	if isConnectorSecretRotation(req.Provider) {
		if req.TTLSeconds != nil {
			a.writeError(w, errStatus(http.StatusBadRequest, "ttl_seconds is unsupported for connector rotation"))
			return
		}
		if idempotencyKey == "" {
			a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
			return
		}
		principal, err := requestPrincipalSubject(r.Context())
		if err != nil {
			a.writeError(w, err)
			return
		}
		bindingTenantID, ok := a.tenant(r)
		if !ok {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		_, requestBinding, err := a.applicationSecretRequestBinding(
			bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(),
			"rotate", "rotation", req.Key, req)
		if err != nil {
			a.writeError(w, err)
			return
		}
		a.mutateBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
			if tenantID != bindingTenantID {
				return 0, nil, errors.New("api: connector rotation binding tenant changed")
			}
			rep, err := a.executeConnectorApplicationSecretRotation(ctx, tenantID, idempotencyKey, requestBinding, req)
			if err != nil {
				return 0, nil, applicationSecretMutationError(err)
			}
			if rep.Queued {
				a.auditSecret(ctx, "secret.rotation.queued", tenantID, req.Key, 0)
			} else {
				a.auditSecret(ctx, "secret.rotation.completed", tenantID, req.Key, 0)
			}
			return http.StatusOK, toSecretRotationResponse(rep), nil
		})
		return
	}
	if isDynamicLeaseRotation(req.Provider) {
		// A201: a dynamic-lease rotation is a durable command too.
		a.rotateDynamicLeaseSecret(w, r, idempotencyKey, req)
		return
	}
	if isStaticSecretRotation(req.Provider) {
		// A14: static providers run through the durable command worker. The
		// request commits the command and returns queued evidence.
		if idempotencyKey == "" {
			a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
			return
		}
		principal, err := requestPrincipalSubject(r.Context())
		if err != nil {
			a.writeError(w, err)
			return
		}
		bindingTenantID, ok := a.tenant(r)
		if !ok {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		_, requestBinding, err := a.applicationSecretRequestBinding(
			bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(),
			"static-rotate", staticRotationSurface, req.Key, req)
		if err != nil {
			a.writeError(w, err)
			return
		}
		a.mutateWithReferenceView(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
			if tenantID != bindingTenantID {
				return 0, nil, errors.New("api: static rotation binding tenant changed")
			}
			if err := a.refuseStaticValueFormChange(ctx, tenantID, req, req.AcceptValueFormChange); err != nil {
				return 0, nil, err
			}
			if _, _, err := a.staticRotationProvider(tenantID, req.Provider, req.Key); err == nil && req.TTLSeconds != nil {
				// A configured provider refuses the compatibility TTL field like
				// a connector does; an unconfigured one keeps its typed 503 below.
				return 0, nil, errStatus(http.StatusBadRequest, "ttl_seconds is unsupported for static rotation")
			}
			cmd, err := a.queueStaticSecretRotation(ctx, tenantID, idempotencyKey, requestBinding, "", req)
			if err != nil {
				var public *apiError
				if errors.As(err, &public) && public.status == http.StatusServiceUnavailable {
					// An unavailable provider is a typed refusal: record it under the
					// request binding so a retry replays it and a changed command
					// under the same key is a conflict, exactly as before A14.
					return http.StatusServiceUnavailable, problem.New(http.StatusServiceUnavailable, public.detail), nil
				}
				return 0, nil, applicationSecretMutationError(err)
			}
			a.auditSecret(ctx, "secret.rotation.queued", tenantID, req.Key, 0)
			safe, err := a.staticRotationReferenceView(ctx, cmd)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusOK, toStaticSecretRotationResponse(safe), nil
		}, false, a.staticRotationCachedReferenceView(req.Provider, req.Key, requestBinding))
		return
	}
	a.writeError(w, errStatus(http.StatusBadRequest, "provider must be connector:<target>, dynamic-lease:<provider>, or a configured static provider"))
}

// createSecretRotationSchedule records a tenant cadence for application-secret
// rotation: connector:<target>, a configured static provider (A15), or a
// dynamic-lease:<provider> whose every due edge issues a new lease of the
// schedule's ttl_seconds and revokes the one before (A201-L1). A provider that
// cannot run the rotation is refused before anything is persisted.
//
//trstctl:mutation
func (a *API) createSecretRotationSchedule(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, body, err := mutationRequestBinding(r, principal)
	defer secret.Wipe(body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var req secretRotationScheduleRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	name := strings.TrimSpace(req.Name)
	provider := strings.TrimSpace(req.Provider)
	key := strings.TrimSpace(req.Key)
	oldRef := strings.TrimSpace(req.OldRef)
	if name == "" || provider == "" || key == "" || oldRef == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "name, provider, key, and old_ref are required"))
		return
	}
	if req.IntervalSeconds <= 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "interval_seconds must be greater than zero"))
		return
	}
	if err := a.requireSecretWrite(r.Context(), tenantID, key); err != nil {
		a.writeError(w, err)
		return
	}
	if isStaticSecretRotation(provider) {
		if err := a.requireStaticRotationProviderWrite(r.Context(), tenantID, provider); err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.mutateWithReferenceView(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		rotationRequest := secretRotationRequest{Provider: provider, Key: key, OldRef: oldRef}
		referenceProviderType := ""
		ttlSeconds := 0
		if isDynamicLeaseRotation(provider) {
			if req.TTLSeconds == nil || *req.TTLSeconds <= 0 {
				return 0, nil, errStatus(http.StatusBadRequest, dynamicLeaseRotationTTLRequiredDetail)
			}
			ttlSeconds = *req.TTLSeconds
		} else if req.TTLSeconds != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "ttl_seconds applies to dynamic-lease:<provider> schedules only")
		}
		if isConnectorSecretRotation(provider) {
			targetID, _, err := connectorSecretRotationTarget(rotationRequest)
			if err != nil {
				return 0, nil, err
			}
			if a.secrets.syncTargets(tenantID)[targetID] == nil {
				return 0, nil, errStatus(http.StatusServiceUnavailable, connectorRotationTargetUnavailableDetail)
			}
		} else if isDynamicLeaseRotation(provider) {
			// A201-L1: the provider must issue and verify a lease of this TTL
			// for the role, and old_ref must be the role's active lease (or
			// none), exactly as for an on-demand dynamic-lease rotation.
			if dynamicLeaseRotationProviderName(provider) == "" {
				return 0, nil, errStatus(http.StatusBadRequest, dynamicLeaseRotationProviderRequiredDetail)
			}
			if _, err := a.dynamicLeaseRotationProviderFor(ctx, tenantID, provider, key, ttlSeconds); err != nil {
				return 0, nil, err
			}
			if err := a.checkDynamicLeaseRotationPredecessor(ctx, tenantID, dynamicLeaseRotationProviderName(provider), key, oldRef); err != nil {
				return 0, nil, err
			}
		} else if staticProvider, _, err := a.staticRotationProvider(tenantID, provider, key); err != nil {
			// A15: static providers are scheduled when a configured provider may
			// mint static credentials for the secret's role; otherwise fail closed.
			return 0, nil, err
		} else {
			referenceProviderType = dynsecret.HostedReferenceProviderType(staticProvider)
			if referenceProviderType == "" {
				receiverAuthority, err := resolveStaticRotationReceiverAuthority(ctx, staticProvider)
				if err != nil {
					return 0, nil, err
				}
				if err := a.checkNativeStaticRotationPredecessor(ctx, tenantID, key, staticProvider, oldRef, receiverAuthority, nil); err != nil {
					return 0, nil, err
				}
				referenceProviderType = store.SecretRotationScheduleNativeReference
			} else if oldRef != staticRotationNoPredecessor {
				current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, key)
				if err != nil {
					return 0, nil, err
				}
				epoch, err := a.applicationSecretTenantEpoch(ctx, tenantID)
				if err != nil {
					return 0, nil, err
				}
				oldRef, err = a.admitStaticRotationPredecessor(ctx, tenantID, epoch, current, staticProvider, oldRef, "")
				if err != nil {
					return 0, nil, err
				}
			}
		}
		if err := refuseRetirementGateOutsideStatic(provider, req.Consumers, req.RetireAfterSeconds); err != nil {
			return 0, nil, err
		}
		if err := validateStaticRotationRetirement(req.Consumers, req.RetireAfterSeconds); err != nil {
			return 0, nil, err
		}
		if staticProvider, _, err := a.staticRotationProvider(tenantID, provider, key); err == nil {
			if err := checkStaticRotationPhase(staticProvider, key, req.AcknowledgeSinglePhase); err != nil {
				return 0, nil, err
			}
			if err := a.refuseStaticValueFormChange(ctx, tenantID, rotationRequest, req.AcceptValueFormChange); err != nil {
				return 0, nil, err
			}
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		nextRunAt := time.Time{}
		if req.NextRunAt != nil {
			nextRunAt = req.NextRunAt.UTC()
		}
		sched, err := a.orch.UpsertSecretRotationSchedule(ctx, tenantID, store.SecretRotationSchedule{
			Name: name, Provider: provider, Key: key, OldRef: oldRef, ReferenceProviderType: referenceProviderType,
			IntervalSeconds: req.IntervalSeconds, Enabled: enabled, NextRunAt: nextRunAt,
			Consumers: req.Consumers, RetireAfterSeconds: req.RetireAfterSeconds,
			SinglePhaseAcknowledged: req.AcknowledgeSinglePhase, ValueFormAccepted: req.AcceptValueFormChange, TTLSeconds: ttlSeconds,
		})
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, toSecretRotationScheduleResponse(sched), nil
	}, false, a.scheduleCachedReferenceView("", "", "", ""))
}

func (a *API) listSecretRotationSchedules(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, after, err := a.pageParams(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	rows, err := a.store.ListSecretRotationSchedulesPage(r.Context(), tenantID, after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]secretRotationScheduleResponse, 0, len(rows))
	for _, row := range rows {
		if err := a.requireSecretRead(r.Context(), tenantID, row.Key); err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				continue // a restricted environment's schedule is not the caller's to see
			}
			a.writeError(w, err)
			return
		}
		items = append(items, toSecretRotationScheduleResponse(row))
	}
	next := ""
	if len(rows) == limit {
		next = encodeCursor(rows[len(rows)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

func (a *API) getSecretRotationSchedule(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	schedule, err := a.store.GetSecretRotationSchedule(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.requireSecretRead(r.Context(), tenantID, schedule.Key); err != nil {
		a.writeError(w, scopedSecretMissing(err, "rotation schedule not found"))
		return
	}
	a.writeJSON(w, http.StatusOK, toSecretRotationScheduleResponse(schedule))
}

//trstctl:mutation
func (a *API) pauseSecretRotationSchedule(w http.ResponseWriter, r *http.Request) {
	a.controlSecretRotationScheduleRequest(w, r, "pause", r.Header.Get("Idempotency-Key"))
}

//trstctl:mutation
func (a *API) resumeSecretRotationSchedule(w http.ResponseWriter, r *http.Request) {
	a.controlSecretRotationScheduleRequest(w, r, "resume", r.Header.Get("Idempotency-Key"))
}

//trstctl:mutation
func (a *API) retireSecretRotationSchedule(w http.ResponseWriter, r *http.Request) {
	a.controlSecretRotationScheduleRequest(w, r, "retire", r.Header.Get("Idempotency-Key"))
}

func (a *API) controlSecretRotationScheduleRequest(w http.ResponseWriter, r *http.Request, action, idempotencyKey string) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	binding, body, err := mutationRequestBinding(r, principal)
	defer secret.Wipe(body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	id := r.PathValue("id")
	view := a.scheduleCachedReferenceView(id, action, idempotencyKey, binding)
	ctx := r.Context()
	schedule, err := a.store.GetSecretRotationSchedule(ctx, tenantID, id)
	if store.IsNotFound(err) {
		// An archived control can only read its completed receipt. A fresh
		// request for a missing schedule must leave the key unclaimed.
		raw, found, lookupErr := a.idem.LookupBound(ctx, tenantID, idempotencyKey, binding)
		switch {
		case lookupErr != nil && !errors.Is(lookupErr, orchestrator.ErrIdempotencyConflict):
			a.writeError(w, lookupErr)
		case found:
			a.writeBoundMutationResponse(w, ctx, tenantID, binding, raw, view)
		default:
			a.writeError(w, err)
		}
		return
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	if err := a.requireRotationScheduleKeyWrite(ctx, tenantID, schedule.Key); err != nil {
		a.writeError(w, scopedSecretMissing(err, "rotation schedule not found"))
		return
	}
	if isStaticSecretRotation(schedule.Provider) {
		if err := a.requireStaticRotationProviderWrite(ctx, tenantID, schedule.Provider); err != nil {
			a.writeError(w, err)
			return
		}
	}
	a.mutateWithReferenceView(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		return a.controlSecretRotationSchedule(ctx, tenantID, id, action, idempotencyKey, binding)
	}, true, view)
}

// scopedSecretMissing renders a restricted-environment read denial (which is
// store.ErrSecretNotFound) as the 404 a missing resource gets; any other error
// passes through.
func scopedSecretMissing(err error, detail string) error {
	if errors.Is(err, store.ErrSecretNotFound) {
		return errStatus(http.StatusNotFound, detail)
	}
	return err
}

// requireRotationScheduleKeyWrite holds a pause, resume or retire to the
// restricted-environment rule that creating the schedule met: a non-member
// sees the schedule as missing, and a member without write access is refused
// (C0062).
func (a *API) requireRotationScheduleKeyWrite(ctx context.Context, tenantID, key string) error {
	if err := a.requireSecretRead(ctx, tenantID, key); err != nil {
		return err
	}
	return a.requireSecretWrite(ctx, tenantID, key)
}

func (a *API) controlSecretRotationSchedule(ctx context.Context, tenantID, id, action, idempotencyKey, binding string) (int, any, error) {
	schedule, err := a.store.GetSecretRotationSchedule(ctx, tenantID, id)
	if err != nil {
		return 0, nil, err
	}
	if err := a.requireRotationScheduleKeyWrite(ctx, tenantID, schedule.Key); err != nil {
		return 0, nil, scopedSecretMissing(err, "rotation schedule not found")
	}
	if isStaticSecretRotation(schedule.Provider) {
		if err := a.requireStaticRotationProviderWrite(ctx, tenantID, schedule.Provider); err != nil {
			return 0, nil, err
		}
	}
	// Reapply a retained control only after checking today's provider scope.
	// Resolve the first result before checking schedule state or connector readiness.
	retained, found, err := a.orch.RecoverSecretRotationScheduleControl(ctx, tenantID, id, action, idempotencyKey, binding)
	if err != nil {
		return 0, nil, err
	}
	if found {
		return http.StatusOK, toSecretRotationScheduleResponse(retained), nil
	}
	if schedule.RetiredAt != nil {
		if action == "retire" {
			// Even a fresh no-op retirement needs an immutable receipt.
			controlled, err := a.orch.ControlSecretRotationSchedule(ctx, tenantID, id, action, "operator_request", idempotencyKey, binding)
			if err != nil {
				return 0, nil, err
			}
			return http.StatusOK, toSecretRotationScheduleResponse(controlled), nil
		}
		return 0, nil, errStatus(http.StatusConflict, "retired rotation schedules cannot be resumed or paused")
	}
	if (action == "pause" && !schedule.Enabled) || (action == "resume" && schedule.Enabled) {
		// A no-op still commits a command receipt before returning success.
		controlled, err := a.orch.ControlSecretRotationSchedule(ctx, tenantID, id, action, "operator_request", idempotencyKey, binding)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, toSecretRotationScheduleResponse(controlled), nil
	}
	if action == "resume" && isStaticSecretRotation(schedule.Provider) {
		if _, _, err := a.staticRotationProvider(tenantID, schedule.Provider, schedule.Key); err != nil {
			return 0, nil, err
		}
		if latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, tenantID, schedule.Key); err != nil {
			return 0, nil, err
		} else if found && !latest.Terminal() {
			return 0, nil, errStatus(http.StatusConflict, staticRotationInFlightDetail)
		}
	} else if action == "resume" {
		if !isConnectorSecretRotation(schedule.Provider) {
			return 0, nil, errStatus(http.StatusServiceUnavailable, dynamicLeaseRotationUnavailableDetail)
		}
		targetID, _, err := connectorSecretRotationTarget(secretRotationRequest{
			Provider: schedule.Provider, Key: schedule.Key, OldRef: schedule.OldRef,
		})
		if err != nil {
			return 0, nil, err
		}
		if a.secrets.syncTargets(tenantID)[targetID] == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, connectorRotationTargetUnavailableDetail)
		}
		current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, schedule.Key)
		if err != nil {
			if errors.Is(err, store.ErrSecretNotFound) {
				return 0, nil, errStatus(http.StatusConflict, "schedule source secret no longer exists")
			}
			return 0, nil, err
		}
		if schedule.OldRef != "version:"+strconv.Itoa(current.Version) {
			return 0, nil, errStatus(http.StatusConflict, "schedule predecessor no longer matches the current secret version")
		}
	}
	controlled, err := a.orch.ControlSecretRotationSchedule(ctx, tenantID, id, action, "operator_request", idempotencyKey, binding)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, toSecretRotationScheduleResponse(controlled), nil
}

type secretVisibilitySourceCounts struct {
	Repository int
	ThirdParty int
	Cloud      int
}

//trstctl:mutation
func (a *API) importSecrets(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.importSecretsEventSourced(w, r, idempotencyKey)
}

func decodeSecretImportRequest(r *http.Request) (req secretImportRequest, err error) {
	// json.Decoder may populate earlier map entries before rejecting a later value
	// or a second JSON document. Install cleanup before Decode so those partial
	// secret allocations are zeroed on every error exit (AN-8).
	defer func() {
		if err != nil {
			wipeSecretImportRequest(&req)
		}
	}()
	err = decodeJSON(r, &req)
	return req, err
}

func wipeSecretImportRequest(req *secretImportRequest) {
	if req == nil {
		return
	}
	for key, value := range req.Values {
		value.wipe()
		delete(req.Values, key)
	}
}

// deleteSecret removes a stored secret. Idempotent (AN-5); a missing secret is 404.
//
//trstctl:mutation
func (a *API) deleteSecret(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	name := r.PathValue("name")
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key header is required for mutations"))
		return
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	bindingTenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if err := a.requireSecretWrite(r.Context(), bindingTenantID, name); err != nil {
		a.writeError(w, err)
		return
	}
	keyDigest, requestBinding, err := a.applicationSecretRequestBinding(
		bindingTenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(), "delete", "native", name, nil)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, idempotencyKey, requestBinding, func(ctx context.Context, tenantID string) (int, any, error) {
		if tenantID != bindingTenantID {
			return 0, nil, errors.New("api: application-secret binding tenant changed")
		}
		status, err := a.executeSecretDelete(ctx, tenantID, name, idempotencyKey, keyDigest, requestBinding)
		return status, nil, err
	})
}

// executeSecretDelete deletes name as one event-sourced command bound to its
// idempotency key: the delete handler's command, and a migration rollback's
// for each secret it created (A243). A replay answers from the command's
// receipt; a missing secret is 404.
func (a *API) executeSecretDelete(ctx context.Context, tenantID, name, idempotencyKey, keyDigest, requestBinding string) (int, error) {
	status, err := a.deleteSecretOnce(ctx, tenantID, name, idempotencyKey, keyDigest, requestBinding)
	if err != nil {
		if _, done := a.settledApplicationSecret(ctx, tenantID, name, "delete", keyDigest, requestBinding, "delete"); done {
			return a.deletedSecretKept(ctx, tenantID, name)
		}
	}
	return status, err
}

func (a *API) deleteSecretOnce(ctx context.Context, tenantID, name, idempotencyKey, keyDigest, requestBinding string) (int, error) {
	tenantEpoch, epochErr := a.applicationSecretTenantEpoch(ctx, tenantID)
	if epochErr != nil {
		return 0, epochErr
	}
	eventID := applicationSecretMutationEventID(tenantID, tenantEpoch, name, "delete", keyDigest)
	if _, ok, receiptErr := a.applicationSecretMaterializedResult(
		ctx, tenantID, eventID, requestBinding, name, "delete"); receiptErr != nil {
		return 0, applicationSecretMutationError(receiptErr)
	} else if ok {
		return a.deletedSecretKept(ctx, tenantID, name)
	}
	fence, payload, prepared, err := a.applicationSecretMutationFence(
		ctx, tenantID, name, "delete", eventID, requestBinding)
	if err != nil {
		return 0, applicationSecretMutationError(err)
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
	if err != nil {
		if errors.Is(err, store.ErrSecretNotFound) {
			return 0, errStatus(http.StatusNotFound, "no such secret")
		}
		return 0, err
	}
	if !prepared {
		commandKeyDigest, commandEvidence, commandErr := a.applicationSecretCommandEvidence(tenantID, idempotencyKey, canonicalApplicationSecretCommand{
			Domain: "trstctl.api.application-secret-command.v2", TenantEpoch: tenantEpoch, Action: "delete",
			Name: name, Surface: "native", ExpectedVersion: current.Version,
		})
		if commandErr != nil {
			return 0, commandErr
		}
		if commandKeyDigest != keyDigest {
			return 0, errors.New("api: application-secret idempotency digest changed")
		}
		payload = projections.ApplicationSecretMutation{
			TenantEpoch: tenantEpoch, Action: "delete", Name: name, ExpectedVersion: current.Version,
			IdempotencyKeyDigest: keyDigest, RequestBinding: requestBinding,
			CommandEvidence: commandEvidence, Surface: "native",
		}
		fence, payload, err = a.claimApplicationSecretMutationFence(ctx, tenantID, name,
			"delete", eventID, projections.EventApplicationSecretDeleted, requestBinding, payload)
		if err != nil {
			return 0, applicationSecretMutationError(err)
		}
	}
	fence, payload, err = a.finalizeApplicationSecretMutationFence(ctx, tenantID, fence, payload)
	if err != nil {
		return 0, applicationSecretMutationError(err)
	}
	if _, _, err := a.appendAndProjectApplicationSecretMutation(ctx, tenantID, fence, payload, prepared); err != nil {
		if _, ok, retiredErr := a.applicationSecretResultAfterFenceRetired(
			ctx, tenantID, eventID, requestBinding, name, "delete", err); retiredErr != nil {
			return 0, retiredErr
		} else if ok {
			return a.deletedSecretKept(ctx, tenantID, name)
		}
		return 0, applicationSecretMutationError(err)
	}
	return a.deletedSecretKept(ctx, tenantID, name)
}

// deletedSecretKept answers a completed deletion. With no deleted-secret
// retention (A236-L4) the tombstone the deletion left is purged at once, so
// the value and its history are gone when the call returns; otherwise it is
// kept for restore until the retention sweep removes it.
func (a *API) deletedSecretKept(ctx context.Context, tenantID, name string) (int, error) {
	if a.secrets.be.DeletedRetention <= 0 {
		if _, err := a.secrets.be.Store.PurgeDeletedSecret(ctx, tenantID, name); err != nil {
			return 0, err
		}
	}
	return http.StatusNoContent, nil
}

// listSecrets returns the tenant's secret NAMES + versions (no values, AN-8).
func (a *API) listSecrets(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	text, err := searchText(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	hidden, err := a.hiddenSecretPrefixes(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var after string
	if cursor := r.URL.Query().Get("cursor"); cursor != "" {
		var valid bool
		after, valid = secretInventoryPosition(cursor)
		if !valid {
			a.writeError(w, errStatus(http.StatusBadRequest, "invalid secret inventory cursor"))
			return
		}
	}
	recs, err := a.secrets.be.Store.ListSecretNamesAfter(r.Context(), tenantID, after, text, hidden, limit+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	var next string
	if len(recs) > limit {
		recs = recs[:limit]
		next = encodeCursor("inventory:" + recs[limit-1].Name)
	}
	environments, err := a.store.SecretProjectEnvironmentSlugs(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]secretMetaResponse, 0, len(recs))
	for _, rec := range recs {
		meta := toSecretMeta(rec)
		meta.Environment = secretNameEnvironment(rec.Name, environments)
		items = append(items, meta)
	}
	// Writers may have secrets:read without access:read. Report the
	// effective host policy alongside the inventory they can already see.
	a.writeJSON(w, http.StatusOK, struct {
		listResponse
		SecretChangeApprovalRequired bool `json:"secret_change_approval_required"`
	}{listResponse{Items: items, NextCursor: next}, a.gate.RequireApproval})
}

// A position contains just the visible name, including significant spaces.
// Tenant and workspace membership are always read from the current request.
func secretInventoryPosition(cursor string) (string, bool) {
	if len(cursor) > 8192 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	if err != nil || !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 || base64.RawURLEncoding.EncodeToString(raw) != cursor {
		return "", false
	}
	name, ok := strings.CutPrefix(string(raw), "inventory:")
	return name, ok && name != ""
}

func toSecretRotationResponse(rep rotation.Report) secretRotationResponse {
	return secretRotationResponse{
		Key: rep.Key, OldRef: rep.OldRef, NewRef: rep.NewRef, Completed: rep.Completed,
		Queued:     rep.Queued,
		RolledBack: rep.RolledBack, RollbackAttempted: rep.RollbackAttempted,
		RollbackFailed: rep.RollbackFailed, RollbackError: rep.RollbackError,
		FailedPhase: rep.FailedPhase,
	}
}

func toSecretRotationScheduleResponse(s store.SecretRotationSchedule) secretRotationScheduleResponse {
	s = store.SecretRotationScheduleReferenceView(s)
	lastError := store.CanonicalSecretRotationScheduleError(s.LastRunStatus, s.LastError)
	if s.OldRef == "" && isStaticSecretRotation(s.Provider) && lastError == "" {
		lastError = store.SecretRotationScheduleReferenceReviewRequired
	}
	return secretRotationScheduleResponse{
		ID: s.ID, TenantID: s.TenantID, Name: s.Name, Provider: s.Provider, Key: s.Key,
		OldRef: s.OldRef, IntervalSeconds: s.IntervalSeconds, Enabled: s.Enabled,
		NextRunAt: s.NextRunAt, LastRunID: s.LastRunID, LastRunAt: s.LastRunAt,
		RetiredAt:     s.RetiredAt,
		LastRunStatus: s.LastRunStatus, LastNewRef: s.LastNewRef,
		LastError: lastError,
		Consumers: s.Consumers, RetireAfterSeconds: s.RetireAfterSeconds, SinglePhaseAcknowledged: s.SinglePhaseAcknowledged,
		ValueFormAccepted: s.ValueFormAccepted,
		TTLSeconds:        s.TTLSeconds, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

type secretReferenceCycleError struct {
	Cycle []string
}

func (e secretReferenceCycleError) Error() string { return "secret reference cycle detected" }

type secretReferenceDepthError struct{}

func (secretReferenceDepthError) Error() string { return "secret reference depth exceeded" }

type secretReferenceBudgetError struct{}

func (secretReferenceBudgetError) Error() string { return "secret reference expansion limit exceeded" }

const (
	secretReferenceStart    = "${secret."
	secretReferenceEnd      = byte('}')
	secretReferenceLimit    = 32
	secretReferenceMaxHops  = 256
	secretReferenceMaxBytes = 1 << 20
	secretReferenceTimeout  = 10 * time.Second
)

func (a *API) resolveSecretValue(ctx context.Context, tenantID, name string, stack []string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, secretReferenceTimeout)
	defer cancel()
	state := &secretReferenceState{memo: make(map[string]secretReferenceMemo)}
	defer state.wipe()
	return a.resolveSecretValueWithState(ctx, tenantID, name, stack, state)
}

type secretReferenceMemo struct {
	value   *secret.Buffer
	version int
}

type secretReferenceState struct {
	hops      int
	memoBytes int
	memo      map[string]secretReferenceMemo
}

func (s *secretReferenceState) wipe() {
	for _, entry := range s.memo {
		entry.value.Destroy()
	}
}

func (a *API) resolveSecretValueWithState(ctx context.Context, tenantID, name string, stack []string, state *secretReferenceState) ([]byte, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	state.hops++
	if state.hops > secretReferenceMaxHops {
		return nil, 0, secretReferenceBudgetError{}
	}
	if len(stack) >= secretReferenceLimit {
		return nil, 0, secretReferenceDepthError{}
	}
	for _, current := range stack {
		if current == name {
			cycle := append(append([]string(nil), stack...), name)
			return nil, 0, secretReferenceCycleError{Cycle: cycle}
		}
	}
	// A235: every hop of a reference is read as the caller; a restricted
	// environment the caller is not granted reads as a missing reference.
	if err := a.requireSecretRead(ctx, tenantID, name); err != nil {
		return nil, 0, err
	}
	if cached, ok := state.memo[name]; ok {
		return append([]byte(nil), cached.value.Bytes()...), cached.version, nil
	}
	rec, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
	if err != nil {
		return nil, 0, err
	}
	plain, err := a.secrets.open(ctx, tenantID, rec.Sealed, sealAAD(tenantID, name))
	if err != nil {
		return nil, 0, err
	}
	defer secret.Wipe(plain)
	collectDecoyRead(ctx, name)
	resolved, err := a.expandSecretReferences(ctx, tenantID, plain, append(stack, name), state)
	if err != nil {
		return nil, 0, err
	}
	if len(resolved) > secretReferenceMaxBytes-state.memoBytes {
		secret.Wipe(resolved)
		return nil, 0, secretReferenceBudgetError{}
	}
	protected, err := secret.NewFrom(resolved)
	if err != nil {
		secret.Wipe(resolved)
		return nil, 0, err
	}
	state.memoBytes += len(resolved)
	state.memo[name] = secretReferenceMemo{value: protected, version: rec.Version}
	return resolved, rec.Version, nil
}

func (a *API) expandSecretReferences(ctx context.Context, tenantID string, value []byte, stack []string, state *secretReferenceState) ([]byte, error) {
	if len(value) > secretReferenceMaxBytes {
		return nil, secretReferenceBudgetError{}
	}
	out := make([]byte, 0, len(value))
	appendBounded := func(chunk []byte) error {
		if len(chunk) > secretReferenceMaxBytes-len(out) {
			secret.Wipe(out)
			return secretReferenceBudgetError{}
		}
		out = append(out, chunk...)
		return nil
	}
	rest := value
	for {
		if err := ctx.Err(); err != nil {
			secret.Wipe(out)
			return nil, err
		}
		idx := bytes.Index(rest, []byte(secretReferenceStart))
		if idx < 0 {
			if err := appendBounded(rest); err != nil {
				return nil, err
			}
			return out, nil
		}
		if err := appendBounded(rest[:idx]); err != nil {
			return nil, err
		}
		refBody := rest[idx+len(secretReferenceStart):]
		end := bytes.IndexByte(refBody, secretReferenceEnd)
		if end < 0 {
			if err := appendBounded(rest[idx:]); err != nil {
				return nil, err
			}
			return out, nil
		}
		refName := string(refBody[:end])
		if refName == "" {
			secret.Wipe(out)
			return nil, errStatus(http.StatusBadRequest, "secret reference path is required")
		}
		refValue, _, err := a.resolveSecretValueWithState(ctx, tenantID, refName, stack, state)
		if err != nil {
			secret.Wipe(out)
			return nil, err
		}
		if err := appendBounded(refValue); err != nil {
			secret.Wipe(refValue)
			return nil, err
		}
		secret.Wipe(refValue)
		rest = refBody[end+1:]
	}
}

func (a *API) writeSecretReferenceError(w http.ResponseWriter, err error) {
	var cycle secretReferenceCycleError
	var depth secretReferenceDepthError
	var budget secretReferenceBudgetError
	switch {
	case errors.As(err, &cycle):
		a.writeProblem(w, problem.New(http.StatusConflict, "secret reference cycle detected").WithExtension("cycle", cycle.Cycle))
	case errors.As(err, &depth):
		a.writeProblem(w, problem.New(http.StatusConflict, "secret reference depth exceeded"))
	case errors.As(err, &budget):
		a.writeProblem(w, problem.New(http.StatusRequestEntityTooLarge, "secret reference expansion limit exceeded"))
	case errors.Is(err, context.DeadlineExceeded):
		a.writeProblem(w, problem.New(http.StatusServiceUnavailable, "secret reference resolution timed out"))
	case errors.Is(err, store.ErrSecretNotFound):
		a.writeProblem(w, problem.New(http.StatusNotFound, "no such secret reference"))
	default:
		a.writeError(w, err)
	}
}

func (r shareCreateResponse) wipeSecrets() { r.Token.wipe() }

func (r shareRedeemResponse) wipeSecrets() { r.Value.wipe() }

func (r pkiSecretResponse) wipeSecrets() {
	r.Certificate.wipe()
	r.PrivateKey.wipe()
}

func (f fetcherFunc) Fetch(ctx context.Context, path string) ([]byte, time.Time, error) {
	return f(ctx, path)
}

// requireSecretReadNoted is requireSecretRead, recording a refused read as
// denied in the secret read audit (B4-04). The caller still sees "no such
// secret", so a refusal does not reveal that the secret exists.
func (a *API) requireSecretReadNoted(r *http.Request, tenantID, name string) error {
	ok, err := a.secretScopeAllows(r.Context(), tenantID, name, false)
	if err != nil {
		return err
	}
	if !ok {
		a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeDenied)
		return errSecretScopeRead
	}
	return nil
}

// recoverySource is the stored version a recovery copies: the one a request
// names, or the one that was current at the time it names.
func (a *API) recoverySource(ctx context.Context, tenantID, name string, req secretRecoverRequest) (store.SecretVersion, error) {
	if req.Version > 0 {
		return a.secrets.be.Store.GetSecretVersion(ctx, tenantID, name, req.Version)
	}
	return a.secrets.be.Store.GetSecretVersionAt(ctx, tenantID, name, req.At)
}

// secretVersionEntry is one stored version in a secret's history: no value.
type secretVersionEntry struct {
	Version              int       `json:"version"`
	WrittenAt            time.Time `json:"written_at"`
	WrittenBy            string    `json:"written_by,omitempty"`
	WrittenVia           string    `json:"written_via,omitempty"`
	RecoveredFromVersion *int      `json:"recovered_from_version,omitempty"`
}

// secretHistoryResponse is the answer to a history read that names no version.
type secretHistoryResponse struct {
	Name     string               `json:"name"`
	Versions []secretVersionEntry `json:"versions"`
}

// listSecretHistory answers a history read that names no version with when each
// version was written, by whom and by what; it carries no value. A version
// from before the origin was kept has none.
func (a *API) listSecretHistory(w http.ResponseWriter, r *http.Request, tenantID, name string) {
	versions, err := a.secrets.be.Store.ListSecretVersions(r.Context(), tenantID, name)
	if err != nil {
		if errors.Is(err, store.ErrSecretNotFound) {
			a.noteSecretRead(r, tenantID, name, projections.SecretReadOutcomeNotFound)
			a.writeProblem(w, problem.New(http.StatusNotFound, "no such secret"))
			return
		}
		a.writeError(w, err)
		return
	}
	out := secretHistoryResponse{Name: name, Versions: make([]secretVersionEntry, 0, len(versions))}
	for _, v := range versions {
		out.Versions = append(out.Versions, secretVersionEntry{Version: v.Version, WrittenAt: v.WrittenAt.UTC(), WrittenBy: v.WrittenBy,
			WrittenVia: v.WrittenVia, RecoveredFromVersion: v.RecoveredFromVersion})
	}
	a.writeJSON(w, http.StatusOK, out)
}

// secretNameEnvironment is the project environment a name belongs to, or empty
// when its first two segments are not a project and one of its environments.
func secretNameEnvironment(name string, environments map[string]map[string]bool) string {
	parts := strings.SplitN(name, "/", 3)
	if len(parts) == 3 && environments[parts[0]][parts[1]] {
		return parts[1]
	}
	return ""
}
