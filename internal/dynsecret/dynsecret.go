// SPDX-License-Identifier: BUSL-1.1

// Package dynsecret is the dynamic-secrets lease engine (S17.1, F65) and provider
// template/conformance harness (S17.1a). A generated credential self-destructs on
// lease expiry, so a leaked one is worthless. Backend revocation is driven through
// a durable queue (the outbox) so revocation survives a control-plane crash
// mid-lease (AN-6); issuance/revocation are idempotent so retries never leave
// duplicate or orphaned credentials (AN-5); leases are tenant-guarded (AN-1) and
// audited (AN-2); generated material is []byte and never logged (AN-8).
package dynsecret

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/dependents"
	"trstctl.com/trstctl/internal/hostaccounts"
)

// GenerateRequest asks a provider for a scoped backend credential.
type GenerateRequest struct {
	Role    string
	TTL     time.Duration
	LeaseID string
	// LeaseExpiresAt is the absolute grant deadline for a PostgreSQL lease.
	// Opening the connection and setting up the role must consume lease time.
	LeaseExpiresAt time.Time
	// Static asks for a long-lived credential with no native expiry: the
	// static-rotation worker retires it explicitly after its successor is live.
	// Providers refuse Static unless the operator opted the provider in.
	Static bool
	// Predecessor is the reference of the credential a static rotation
	// replaces (empty or "none" for the first). A two-user rotation stages the
	// other account of the role's pair (A240).
	Predecessor string
	// TenantEpoch is the tenant registration epoch the lease or rotation
	// command belongs to. The control plane binds principal names to it, so a
	// re-registered tenant UUID never derives an erased registration's names.
	TenantEpoch string
	// PrincipalSuffix is the keyed, lease-bound suffix a backend names its
	// principal with (KeyedPrincipalSuffix: 16 lowercase hex digits). It is
	// public, part of a name, but nobody can compute or choose it without the
	// deployment key, so no request can be handed another lease's principal
	// (CR-220). A request with a LeaseID must carry one: name builders refuse
	// a lease without it.
	PrincipalSuffix string
}

// StaticRotationProvider is the optional contract a provider implements when
// its operator allowed long-lived (static) credentials to be minted and verified
// through it. The static-rotation worker checks the role before queueing and
// verifies a staged credential before retiring its predecessor.
type StaticRotationProvider interface {
	AllowsStaticRotation(role string) bool
	// VerifyStaticCredential proves the staged credential works at the provider
	// (a connection, a signed call). It returns the closed verification mode it
	// used ("connected", "not_available") and an error when the proof failed.
	VerifyStaticCredential(ctx context.Context, backendRef string, credential []byte) (string, error)
}

// StaticRotationValueFormer names the form of the secret value a static
// rotation writes: connection_url, mysql_dsn or json. An empty answer means the
// provider writes a value whose form trstctl does not check.
type StaticRotationValueFormer interface {
	StaticRotationValueForm(role string) string
}

// StaticRotationReferenceOwner checks provider-local evidence for a role's
// own principal. A fixed principal requires this match even when an earlier
// rotation recorded a reference under the same provider ID.
type StaticRotationReferenceOwner interface {
	OwnsStaticRotationReference(role, reference string) (owned, fixedPrincipal bool)
}

// StaticRotationAuthority identifies the configured provider and role across
// restarts. A different receiver or role binding must produce a different ID.
type StaticRotationAuthority interface {
	StaticRotationAuthority(role string) string
}

// StaticRotationReceiverAuthority proves the operator-configured receiver
// material whose source can change independently of the provider config.
type StaticRotationReceiverAuthority interface {
	StaticRotationRequiresReceiverBinding() bool
	ResolveStaticRotationReceiverAuthority(ctx context.Context) (string, error)
}

type staticRotationReceiverAuthorityKey struct{}

func WithStaticRotationReceiverAuthority(ctx context.Context, authority string) context.Context {
	return context.WithValue(ctx, staticRotationReceiverAuthorityKey{}, authority)
}

func ExpectedStaticRotationReceiverAuthority(ctx context.Context) (string, bool) {
	authority, ok := ctx.Value(staticRotationReceiverAuthorityKey{}).(string)
	return authority, ok
}

// StaticRotationCredentialRevoker retains the role at the provider's static
// retirement boundary. An implementation may handle normal lease revocation
// separately when that operation has a different reference format.
type StaticRotationCredentialRevoker interface {
	RevokeStaticRotationCredential(ctx context.Context, role, reference string) error
}

// StaticRotationSessionRetirer ends access opened with an in-place account's
// predecessor password. The account itself must stay active for its verified
// successor, so ordinary credential revocation cannot be used here.
type StaticRotationSessionRetirer interface {
	RetireStaticRotationSessions(ctx context.Context, role, successorRef string) error
}

// StaticCredentialRestorer is an explicit native inverse for an in-place
// rotation. Success means the exact predecessor authenticates upstream again;
// the outbox worker may only then publish it as recovered vault state.
type StaticCredentialRestorer interface {
	RestoreStaticCredential(ctx context.Context, role, backendRef string, credential []byte) error
}

// PreparedStaticRotationProvider preflights native state without mutation,
// then applies one durable sealed preparation. Unlike PreparedProvider, its
// preparation may perform read-only native I/O in the outbox worker.
type PreparedStaticRotationProvider interface {
	StaticRotationBinding(role string) string
	PrepareStaticCredential(ctx context.Context, req GenerateRequest) ([]byte, error)
	GenerateStaticPrepared(ctx context.Context, req GenerateRequest, prepared []byte) (Credential, error)
	RestorePreparedStaticCredential(ctx context.Context, req GenerateRequest, prepared, old []byte) error
}

// PreparedHostStaticRotationProvider binds the prepared phase to one host job.
// old is opened by tenant custody; no plaintext is returned as public intent.
type PreparedHostStaticRotationProvider interface {
	PreparedHostRotationIntent(GenerateRequest, []byte, []byte) (hostaccounts.RotationIntent, error)
}

// PreparedHostRotationSettlement reports a prepared host generation the host
// proved it never applied (A268-O1): the account keeps its current password,
// so the rotation ends with nothing to restore.
type PreparedHostRotationSettlement interface {
	PreparedHostRotationNotApplied(context.Context, GenerateRequest) (bool, error)
}

// StaticRecoveryCredentialValidator validates retained recovery material locally.
// It never authenticates that value against an upstream account that may drift.
type StaticRecoveryCredentialValidator interface {
	ValidateStaticRecoveryCredential(GenerateRequest, []byte) error
}

// PreparedStaticRotationVerifier proves the exact native object and final
// prepared generation without performing a reset or trying alternate passwords.
type PreparedStaticRotationVerifier interface {
	VerifyStaticPreparedCredential(context.Context, GenerateRequest, []byte, []byte) error
}

// TwoUserRotationProvider is a StaticRotationProvider whose roles may
// alternate between two fixed accounts instead of minting a principal per
// rotation (A240): a rotation stages the account its predecessor does not
// name, and retirement replaces the predecessor's password, so grants persist.
type TwoUserRotationProvider interface {
	// RotationAccounts returns role's account pair, if it has one.
	RotationAccounts(role string) ([2]string, bool)
}

// TwoUserRetirer is a TwoUserRotationProvider that says what retiring one
// account of a pair does there, for the preview (A240).
type TwoUserRetirer interface {
	TwoUserRetirement() string
}

// Rotation phases (A240). Two-phase: the predecessor keeps working until the
// rotation retires it. Single-phase: issuing the successor invalidates the
// predecessor at once, so consumers fail until they read the new version.
const (
	RotationTwoPhase    = "two_phase"
	RotationSinglePhase = "single_phase"
)

// ErrNoSelfProof is what a backend's VerifyCredential returns for a credential
// it cannot prove without side effects (a scoped key whose permitted calls the
// operator chose): the rotation records verify mode not_available (A240).
var ErrNoSelfProof = errors.New("dynsecret: the credential has no side-effect-free proof")

// RotationPhaser is a StaticRotationProvider that says which phase model its
// rotation of role follows; a provider that does not is two-phase.
type RotationPhaser interface {
	RotationPhase(role string) string
}

// LeaseCredentialVerifier proves a lease credential works at its provider:
// dynamic-lease rotation (A201) verifies the new lease's credential before it
// retires the predecessor. It returns the closed mode it used ("connected",
// "authenticated", "not_available") and an error when the proof failed.
type LeaseCredentialVerifier interface {
	VerifyLeaseCredential(ctx context.Context, credential []byte) (string, error)
}

// Credential is a generated backend credential. BackendRef is the handle the
// backend uses to revoke it (e.g. a username or access-key id); Secret is the
// material handed to the caller (AN-8 []byte).
type Credential struct {
	BackendRef string
	Secret     []byte
	Metadata   map[string]string
}

// Provider generates and revokes credentials at one backend. Concrete providers
// (S17.2–S17.8) implement only these; the engine and template supply leasing,
// durable revocation, idempotency, and audit.
type Provider interface {
	Name() string
	Generate(ctx context.Context, req GenerateRequest) (Credential, error)
	Revoke(ctx context.Context, backendRef string) error
}

// PreparedProvider splits local credential preparation from the provider-side
// external mutation. The bounded outbox worker seals and event-projects Prepared
// bytes before its first provider call; every retry then applies exactly the same
// prepared identity. Prepare runs only in that worker and MUST be local-only.
type PreparedProvider interface {
	Provider
	Prepare(ctx context.Context, req GenerateRequest) ([]byte, error)
	GeneratePrepared(ctx context.Context, req GenerateRequest, prepared []byte) (Credential, error)
}

// LeaseState is the state of a lease.
type LeaseState string

const (
	LeasePending LeaseState = "pending"
	LeaseActive  LeaseState = "active"
	LeaseFailed  LeaseState = "failed"
	LeaseRevoked LeaseState = "revoked"
)

// PendingLeaseError carries the lookup ID of a durable request whose
// outcome was still unknown when the caller stopped waiting. It holds no
// provider material and never represents a successful grant.
type PendingLeaseError struct {
	LeaseID string
	Cause   error
}

func (*PendingLeaseError) Error() string {
	return "dynsecret: lease request retained while awaiting provider"
}
func (e *PendingLeaseError) Unwrap() error { return e.Cause }

var (
	ErrUnknownProvider    = errors.New("dynsecret: unknown provider")
	ErrLeaseNotFound      = errors.New("dynsecret: lease not found")
	ErrRenewalUnconfirmed = errors.New("dynsecret: PostgreSQL renewal unconfirmed")
	ErrLeaseNotActive     = errors.New("dynsecret: lease not active")
	ErrLeaseHardExpiry    = errors.New("dynsecret: renewal exceeds provider hard expiry")
	ErrLeaseMinimumTTL    = errors.New("dynsecret: Kubernetes rotating renewal needs at least 10 minutes of remaining lifetime")
	ErrAWSSTSMinimumTTL   = errors.New("dynsecret: AWS STS rotating renewal needs at least 15 minutes of remaining lifetime")
	// ErrLeaseNotRenewable is a one-time code's lease (TOTP, A239): the code
	// lapses at the end of its time step, so only a new lease gets a new code.
	ErrLeaseNotRenewable = errors.New("dynsecret: a one-time code can't be renewed; issue a new lease for the next code")
	// ErrCertificateNotExtendable is an SSH certificate lease's (A239-L11):
	// the certificate's validity is signed into it, so the lease can't
	// outlive it.
	ErrCertificateNotExtendable = errors.New("dynsecret: an SSH certificate can't be extended; issue a new lease for a new certificate")
	// ErrLeaseNotExtendable is an access token's lease (OAuth client
	// credentials, A239): the authorization server fixed the token's lifetime
	// when it issued it, so only a new lease gets a new token.
	ErrLeaseNotExtendable = errors.New("dynsecret: an access token can't be extended; issue a new lease for a new token")
	// ErrNoProviders means the tenant has no dynamic-secret provider
	// configured, so there is no lease lifecycle to run. It is a missing
	// configuration, not a server fault.
	ErrNoProviders = errors.New("dynsecret: no dynamic-secret provider is configured for this tenant")
)

// Lease is the durable record of a generated credential's lifecycle.
type Lease struct {
	ID         string
	TenantID   string
	Provider   string
	Role       string
	BackendRef string
	State      LeaseState
	IssuedAt   time.Time
	ExpiresAt  time.Time
	// HardExpiresAt is the original renewal ceiling, not proof of native
	// credential expiry. Provider removal is confirmed separately below.
	HardExpiresAt         time.Time
	RevocationStatus      string
	RevokedAt             *time.Time
	RevocationCompletedAt *time.Time
	// RevocationMethod is how the credential ended, for a provider that says
	// (RevocationMethodDenyPolicy or RevocationMethodNativeExpiry, N3;
	// RevocationMethodTokenRevoked, OD-5).
	RevocationMethod string
	// RequestedBy is the subject whose request opened the lease (G1-L1);
	// empty for a lease from before it was recorded.
	RequestedBy string
}

// RevokeItem is a queued backend revocation.
type RevokeItem struct {
	TenantEpoch string `json:"tenant_epoch,omitempty"`
	LeaseID     string
	Provider    string
	BackendRef  string
	AttemptID   string `json:"attempt_id,omitempty"`
}

// RevokeQueue is the durable revocation outbox (AN-6): a revocation enqueued here
// survives a control-plane crash and is replayed by RunRevocations. The
// PostgreSQL-backed orchestrator.Outbox satisfies this in production; MemoryQueue
// is the in-process implementation.
type RevokeQueue interface {
	Enqueue(ctx context.Context, item RevokeItem) error
	Pending(ctx context.Context) ([]RevokeItem, error)
	Done(ctx context.Context, leaseID string) error
}

// Config configures the Engine.
type Config struct {
	TenantID  string
	Providers []Provider
	Queue     RevokeQueue
	Audit     auditsink.Auditor
	Clock     func() time.Time
	Gate      func(ctx context.Context, provider, role string) (bool, string) // optional policy gate
	Dependent dependents.Recorder
}

// Engine runs the dynamic-secret lease lifecycle.
type Engine struct {
	cfg       Config
	providers map[string]Provider
	mu        sync.Mutex
	leases    map[string]Lease
	idem      map[string]string
}

// New validates configuration and constructs an Engine.
func New(cfg Config) (*Engine, error) {
	if cfg.TenantID == "" {
		return nil, fmt.Errorf("dynsecret: TenantID required (AN-1)")
	}
	if cfg.Queue == nil {
		return nil, fmt.Errorf("dynsecret: RevokeQueue required (AN-6)")
	}
	m := map[string]Provider{}
	for _, p := range cfg.Providers {
		m[p.Name()] = p
	}
	if cfg.Audit == nil {
		cfg.Audit = auditsink.Nop{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Engine{cfg: cfg, providers: m, leases: map[string]Lease{}, idem: map[string]string{}}, nil
}

// Issue generates a credential and opens a lease. Idempotent on idempotencyKey: a
// replay returns the original lease without generating a second credential.
func (e *Engine) Issue(ctx context.Context, provider, role string, ttl time.Duration, idempotencyKey string) (Lease, []byte, error) {
	p, ok := e.providers[provider]
	if !ok {
		return Lease{}, nil, fmt.Errorf("%w %q", ErrUnknownProvider, provider)
	}
	if e.cfg.Gate != nil {
		if allowed, reason := e.cfg.Gate(ctx, provider, role); !allowed {
			return Lease{}, nil, fmt.Errorf("dynsecret: policy denied %s/%s: %s", provider, role, reason)
		}
	}
	e.mu.Lock()
	if idempotencyKey != "" {
		if id, ok := e.idem[idempotencyKey]; ok {
			l := e.leases[id]
			e.mu.Unlock()
			return l, nil, nil // replay: credential already delivered once
		}
	}
	e.mu.Unlock()

	idb, _ := crypto.RandomBytes(12)
	leaseID := "lease-" + hex.EncodeToString(idb)
	// The library engine's lease IDs are random, so a suffix drawn from the
	// same randomness is as unguessable as the control plane's keyed one.
	cred, err := p.Generate(ctx, GenerateRequest{Role: role, TTL: ttl, LeaseID: leaseID, PrincipalSuffix: crypto.SHA256Hex(idb)[:keyedPrincipalSuffixDigits]})
	if err != nil {
		return Lease{}, nil, fmt.Errorf("dynsecret: generate: %w", err)
	}
	now := e.cfg.Clock()
	lease := Lease{ID: leaseID, TenantID: e.cfg.TenantID, Provider: provider, Role: role, BackendRef: cred.BackendRef, State: LeaseActive, IssuedAt: now, ExpiresAt: now.Add(ttl)}
	if err := e.recordDependent(ctx, lease); err != nil {
		if revokeErr := p.Revoke(ctx, cred.BackendRef); revokeErr != nil {
			return Lease{}, nil, fmt.Errorf("dynsecret: record dependent: %w; cleanup revoke: %v", err, revokeErr)
		}
		return Lease{}, nil, err
	}
	e.mu.Lock()
	e.leases[leaseID] = lease
	if idempotencyKey != "" {
		e.idem[idempotencyKey] = leaseID
	}
	e.mu.Unlock()
	e.audit(ctx, "dynsecret.lease.issued", lease)
	return lease, cred.Secret, nil
}

func (e *Engine) recordDependent(ctx context.Context, lease Lease) error {
	if e.cfg.Dependent == nil {
		return nil
	}
	return e.cfg.Dependent.RecordDependent(ctx, dependents.Record{
		TenantID:         lease.TenantID,
		ProtectedByKeyID: lease.Provider,
		Kind:             dependents.KindLeasedSecret,
		DependentID:      lease.ID,
		IdempotencyKey:   lease.ID,
		Source:           "dynsecret.issue",
		Metadata: map[string]string{
			"provider":    lease.Provider,
			"role":        lease.Role,
			"backend_ref": lease.BackendRef,
		},
	})
}

// Renew extends a lease's expiry.
func (e *Engine) Renew(ctx context.Context, leaseID string, extend time.Duration) (Lease, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.leases[leaseID]
	if !ok {
		return Lease{}, fmt.Errorf("%w %q", ErrLeaseNotFound, leaseID)
	}
	if l.State != LeaseActive {
		return Lease{}, fmt.Errorf("%w %q", ErrLeaseNotActive, leaseID)
	}
	l.ExpiresAt = l.ExpiresAt.Add(extend)
	e.leases[leaseID] = l
	e.audit(ctx, "dynsecret.lease.renewed", l)
	return l, nil
}

// Revoke marks a lease revoked and durably enqueues the backend revocation (AN-6).
// Idempotent: revoking an already-revoked lease is a no-op.
func (e *Engine) Revoke(ctx context.Context, leaseID string) error {
	e.mu.Lock()
	l, ok := e.leases[leaseID]
	if !ok {
		e.mu.Unlock()
		return fmt.Errorf("%w %q", ErrLeaseNotFound, leaseID)
	}
	if l.State == LeaseRevoked {
		e.mu.Unlock()
		return nil
	}
	l.State = LeaseRevoked
	e.leases[leaseID] = l
	e.mu.Unlock()

	if err := e.cfg.Queue.Enqueue(ctx, RevokeItem{LeaseID: l.ID, Provider: l.Provider, BackendRef: l.BackendRef}); err != nil {
		return fmt.Errorf("dynsecret: enqueue revoke: %w", err)
	}
	e.audit(ctx, "dynsecret.lease.revoked", l)
	return nil
}

// GetLease returns one lease metadata record. The generated credential itself is
// intentionally not retained here; callers only get it from Issue's first response.
func (e *Engine) GetLease(leaseID string) (Lease, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	l, ok := e.leases[leaseID]
	if !ok {
		return Lease{}, fmt.Errorf("%w %q", ErrLeaseNotFound, leaseID)
	}
	return l, nil
}

// ExpireDue revokes every active lease whose expiry has passed (the expiry sweep).
func (e *Engine) ExpireDue(ctx context.Context, now time.Time) (int, error) {
	e.mu.Lock()
	var due []string
	for id, l := range e.leases {
		if l.State == LeaseActive && !now.Before(l.ExpiresAt) {
			due = append(due, id)
		}
	}
	e.mu.Unlock()
	for _, id := range due {
		if err := e.Revoke(ctx, id); err != nil {
			return 0, err
		}
	}
	return len(due), nil
}

// RunRevocations is the durable revocation worker: it drains the queue and calls
// the provider's backend revoke for each item, marking each done only on success.
// Because the queue is durable, this revokes credentials whose lease was created
// before a crash — the defining AN-6 property.
func (e *Engine) RunRevocations(ctx context.Context) (int, error) {
	items, err := e.cfg.Queue.Pending(ctx)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, it := range items {
		p, ok := e.providers[it.Provider]
		if !ok {
			continue // provider not registered in this process; leave for one that has it
		}
		if err := p.Revoke(ctx, it.BackendRef); err != nil {
			continue // fail-safe: leave it queued for retry
		}
		if err := e.cfg.Queue.Done(ctx, it.LeaseID); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

func (e *Engine) audit(ctx context.Context, event string, l Lease) {
	_ = auditsink.Emit(ctx, e.cfg.Audit, nil, event, e.cfg.TenantID,
		[]byte(fmt.Sprintf(`{"lease":%q,"provider":%q,"role":%q,"backend_ref":%q,"state":%q}`, l.ID, l.Provider, l.Role, l.BackendRef, l.State)))
}

// MemoryQueue is an in-process durable-semantics RevokeQueue for single-node and
// tests. It persists across "engine restarts" when shared, modeling the outbox.
type MemoryQueue struct {
	mu      sync.Mutex
	pending map[string]RevokeItem
}

// NewMemoryQueue constructs a MemoryQueue.
func NewMemoryQueue() *MemoryQueue { return &MemoryQueue{pending: map[string]RevokeItem{}} }

// Enqueue implements RevokeQueue.
func (q *MemoryQueue) Enqueue(_ context.Context, item RevokeItem) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.pending[item.LeaseID] = item
	return nil
}

// Pending implements RevokeQueue.
func (q *MemoryQueue) Pending(_ context.Context) ([]RevokeItem, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]RevokeItem, 0, len(q.pending))
	for _, it := range q.pending {
		out = append(out, it)
	}
	return out, nil
}

// Done implements RevokeQueue.
func (q *MemoryQueue) Done(_ context.Context, leaseID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.pending, leaseID)
	return nil
}

// Conform exercises a Provider through a full lifecycle including an interrupted
// (crash) revocation, asserting it generates a scoped credential and revokes it at
// the backend — and that backend revoke is idempotent (a re-revoke is safe). Every
// S17.2–S17.8 provider must pass this.
func Conform(p Provider) error {
	ctx := context.Background()
	if p == nil || p.Name() == "" {
		return fmt.Errorf("dynsecret: provider has no name")
	}
	cred, err := p.Generate(ctx, GenerateRequest{Role: "conformance", TTL: time.Minute, LeaseID: "l1", PrincipalSuffix: strings.Repeat("a", keyedPrincipalSuffixDigits)})
	if err != nil {
		return fmt.Errorf("dynsecret: %s generate: %w", p.Name(), err)
	}
	if cred.BackendRef == "" || len(cred.Secret) == 0 {
		return fmt.Errorf("dynsecret: %s produced no scoped credential", p.Name())
	}
	if err := p.Revoke(ctx, cred.BackendRef); err != nil {
		return fmt.Errorf("dynsecret: %s revoke: %w", p.Name(), err)
	}
	// Interrupted lease: a credential generated but whose revoke is replayed after a
	// crash must still revoke, and a double-revoke must be safe (idempotent).
	cred2, err := p.Generate(ctx, GenerateRequest{Role: "conformance", TTL: time.Minute, LeaseID: "l2", PrincipalSuffix: strings.Repeat("b", keyedPrincipalSuffixDigits)})
	if err != nil {
		return fmt.Errorf("dynsecret: %s second generate: %w", p.Name(), err)
	}
	if err := p.Revoke(ctx, cred2.BackendRef); err != nil {
		return fmt.Errorf("dynsecret: %s interrupted-lease revoke: %w", p.Name(), err)
	}
	if err := p.Revoke(ctx, cred2.BackendRef); err != nil {
		return fmt.Errorf("dynsecret: %s double-revoke not idempotent: %w", p.Name(), err)
	}
	return nil
}
