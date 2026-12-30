// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/auditsink"
	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/managedkeystate"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenancy"
)

// Message is one external call to perform, as recorded in the outbox. The
// dispatcher hands it to a Handler; the IdempotencyKey lets the receiver collapse
// at-least-once redeliveries to a single effect (the AN-5 ↔ AN-6 bridge).
type Message struct {
	// VaultRecoverySHA256 binds the original child payload to an issuer-admin
	// evidence snapshot. This delivery can only read back an existing result.
	VaultRecoverySHA256 string
	ID                  int64
	QueuedAt            time.Time
	TenantID            string
	Destination         string
	IdempotencyKey      string
	Payload             []byte
	Attempts            int
	EffectLane          string
	// RequiredAgentRole is copied from the durable row into the delivery
	// attempt. Reservation cannot constrain a control-plane handler unless that
	// handler can see which executor owns the row.
	RequiredAgentRole string
	// ReceiverAttemptID identifies this invocation's durable remote-work hold.
	// Only terminal evidence for this invocation may release it; retries get
	// different IDs. It is assigned by delivery, never read from the payload.
	ReceiverAttemptID string
}

// Entry is a new outbox row to enqueue alongside a state change.
type Entry struct {
	// ReservedID is used only when replaying an event whose original SQL
	// transaction rolled back after the event append. It preserves the exact
	// outbox identity already named by immutable receipt evidence.
	ReservedID     int64
	TenantID       string
	Destination    string
	IdempotencyKey string
	Payload        []byte
	// EffectLane partitions unrelated receivers that share one destination.
	// Empty defaults to Destination for backward-compatible strict ordering.
	EffectLane string
	// RequiredAgentRole is the agent role this row demands if an agent claims it
	// (epic A3): "" for kind-level rules only, "host"/"network" to demand that
	// role, "control_plane" to make the row never agent-claimable. Stamped at
	// enqueue from the target's vantage — the one moment the enqueuing code
	// knows what the target is — and read back as a plain column by the claim
	// SQL, which cannot decode a sealed payload.
	RequiredAgentRole string
	// RequiredAgentID narrows the row to ONE agent (epic A5). An agent.upgrade
	// job is an instruction to a specific machine to replace its own binary;
	// letting any fleet member claim it would hand agent A the order meant for
	// agent B. Empty means no per-agent demand.
	RequiredAgentID string
	// NotBefore places a new row in its queue. Zero is now; an earlier time
	// (see UrgentAt) goes ahead of ordinary work. It is no part of the
	// command's identity.
	NotBefore time.Time
}

// OutboxCommandConflictError identifies both sides of a receiver-key collision
// without copying executable payloads into logs or error strings. Callers that
// are explicitly recovery-aware may turn it into durable quarantine evidence;
// ordinary mutation paths still see store.ErrIdempotencyConflict and fail closed.
type OutboxCommandConflictError struct {
	TenantID                   string
	IdempotencyKey             string
	ExistingOutboxID           int64
	ExistingDestination        string
	ExistingEffectLane         string
	ExistingPayloadSHA256      string
	ExistingRequiredAgentRole  string
	ExistingRequiredAgentID    string
	CandidateDestination       string
	CandidateEffectLane        string
	CandidatePayloadSHA256     string
	CandidateRequiredAgentRole string
	CandidateRequiredAgentID   string
}

func (e *OutboxCommandConflictError) Error() string {
	return store.ErrIdempotencyConflict.Error() + ": outbox key belongs to a different receiver command"
}

func (e *OutboxCommandConflictError) Unwrap() error { return store.ErrIdempotencyConflict }

// Record is the observable state of an outbox row, including its retry bookkeeping.
type Record struct {
	ID             int64
	TenantID       string
	Destination    string
	IdempotencyKey string
	Status         string
	Attempts       int
	LastError      string
	Payload        []byte
	// LeaseHeld reports that a dispatch worker currently holds this row's lease
	// (status 'processing' with an unexpired lease_until). An in-request drainer
	// that performs the external call itself must skip such a row: the leaseholder
	// is already performing that same effect and is the only party allowed to
	// complete the row (AN-6).
	LeaseHeld bool
}

type claimedOutboxEntry struct {
	halfOpenProbe     *circuitProbe
	id                int64
	msg               Message
	attempts          int
	retryAttemptLimit int
	// outageAttempts are the earlier attempts that ended at an outage of this
	// installation's own systems. They are part of attempts and not of the budget.
	outageAttempts int
	// claimedAt is when this worker took the row; holdClaim never keeps its
	// lease past claimedAt + the delivery deadline + one lease (A98-L1).
	claimedAt time.Time
}

// budgetSpent reports whether this attempt was the last. An operator's explicit retry is a
// grant of exactly one attempt, whatever ends it.
func (c claimedOutboxEntry) budgetSpent(automaticLimit int) bool {
	if c.retryAttemptLimit > 0 {
		return c.attempts >= c.retryAttemptLimit
	}
	return c.attempts-c.outageAttempts >= automaticLimit
}

// waitsForOwnSystems reports whether the attempt ended at an outage of the signer or the
// event log, so the work waits for the end of it instead of using up its budget.
func (c claimedOutboxEntry) waitsForOwnSystems(err error) bool {
	return c.retryAttemptLimit == 0 && isOwnOutage(err)
}

// A changed destination invalidates the operator's test. Retrying it
// could send the old command if an administrator restores that address.
// Keep ordinary receiver failures and ambiguous effects on their usual budget.
func (c claimedOutboxEntry) terminalFailure(limit int, err error) bool {
	if err == nil || IsDeliveryDeferred(err) || c.waitsForOwnSystems(err) || isReceiverWait(err) {
		return false
	}
	if _, waits := targetWaitOf(err); waits && c.retryAttemptLimit == 0 {
		return false
	}
	if c.retryAttemptLimit == 0 && keepsTrying(err) && !c.msg.QueuedAt.IsZero() && time.Since(c.msg.QueuedAt) < keepTryingFor {
		return false
	}
	if c.budgetSpent(limit) || isEndedRefusal(err) {
		return true
	}
	reason := persistedDeliveryError(err)
	// A certificate that the rule refuses is kept as the order's answer: the
	// same command can only read it again, so it ends and waits for a person.
	if reason == enrollmentdiag.SignedProfileRefused {
		return true
	}
	if !IsDefiniteNoEffect(err) {
		return false
	}
	// A refusal of the profile or of the names, proven before any signature,
	// repeats on every retry of the same command: end the job at once with its
	// reason (B4-03).
	if reason == "certificate_profile_refused" || reason == store.BuiltInCANamesRefusedClass || reason == store.SignedBeforeRestoreClass ||
		reason == store.NoRenewalCertificateClass {
		return true
	}
	// A target whose certificate is not trusted, or that refuses the provider's
	// own sign-in, says the same on every retry; trying again only adds
	// refused sign-ins toward a lockout.
	if c.msg.Destination == "dynsecret.issue" &&
		(reason == store.StaticRotationClassUntrusted || reason == store.StaticRotationClassRefusedSignIn) {
		return true
	}
	return c.notNeeded(err) ||
		(c.msg.Destination == "notification.test" && reason == "notification_test_destination_changed") ||
		(strings.HasPrefix(c.msg.Destination, "notification.") && reason == store.NotificationNoChannelExpired)
}

// notNeeded reports a notice that is not sent on purpose: its approval was answered, its
// site was closed or its reminder was overtaken. It ends as canceled, not as failed.
func (c claimedOutboxEntry) notNeeded(err error) bool {
	if err == nil || !IsDefiniteNoEffect(err) || !strings.HasPrefix(c.msg.Destination, "notification.") {
		return false
	}
	reason := persistedDeliveryError(err)
	return store.InactiveExpiryReminder(c.msg.Destination, c.msg.IdempotencyKey, reason) ||
		(c.msg.Destination == notify.DestinationApproval && reason == notify.ApprovalInactive) ||
		reason == store.ClosedSiteNotification
}

// CircuitState is the worker-side circuit breaker state for one tenant/destination.
type CircuitState string

const (
	CircuitClosed   CircuitState = "closed"
	CircuitOpen     CircuitState = "open"
	CircuitHalfOpen CircuitState = "half-open"
)

// CircuitSnapshot is the operator-visible retry circuit state for one tenant and
// outbox destination. It is in-memory worker state; durable delivery truth remains
// in the outbox rows.
type CircuitSnapshot struct {
	TenantID    string
	Destination string
	State       CircuitState
	Failures    int
	OpenUntil   time.Time
	UpdatedAt   time.Time
	LastError   string
}

// CircuitTransition separates the destination family from the tenant's effect lane.
// The family is suitable for aggregate telemetry; the lane remains available to
// tenant-scoped diagnostics.
type CircuitTransition struct {
	TenantID    string
	Destination string
	Lane        string
	From        CircuitState
	To          CircuitState
	Failures    int
	OpenUntil   time.Time
}

type circuitKey struct {
	tenantID    string
	destination string
}

func (k circuitKey) string() string { return k.tenantID + "\x1f" + k.destination }

// circuitProbe identifies one reservation so stale cleanup cannot release a newer probe.
type circuitProbe struct {
	key circuitKey
}

type outboxCircuit struct {
	probe     *circuitProbe
	family    string
	state     CircuitState
	failures  int
	openUntil time.Time
	updatedAt time.Time
	// failedAt is the last recorded delivery failure; unlike updatedAt it is
	// not moved by probe reservation, so a lane whose failures stopped (its
	// rows dead-lettered or its object deleted) can be forgotten (C0438).
	failedAt  time.Time
	lastError string
	// quietProbe is set when a reserved probe went unclaimed and the circuit
	// went back to open, so the next reservation does not report a second
	// Open to HalfOpen transition per claim (C0438).
	quietProbe bool
}

// Handler performs the external call for a Message. It must be idempotent on the
// message's IdempotencyKey, since delivery is at-least-once.
type Handler interface {
	Deliver(ctx context.Context, m Message) error
}

// TerminalFailureHandler records a domain terminal-state fact before an outbox
// row is dead-lettered. The event/projection write happens while the row still has
// a recoverable processing lease; if it fails, Dispatch leaves the lease intact so
// recovery retries the failure fact instead of silently losing user-visible state.
type TerminalFailureHandler interface {
	DeliverTerminalFailure(ctx context.Context, m Message, cause error) error
}

// HandlerFunc adapts a function to a Handler.
type HandlerFunc func(ctx context.Context, m Message) error

// Deliver calls f.
func (f HandlerFunc) Deliver(ctx context.Context, m Message) error { return f(ctx, m) }

// delayedRetryError is a failed attempt whose next one must not come before a
// given time has passed.
type delayedRetryError struct {
	cause   error
	atLeast time.Duration
}

func (e *delayedRetryError) Error() string { return e.cause.Error() }
func (e *delayedRetryError) Unwrap() error { return e.cause }

// RetryNoSoonerThan marks a failure that the receiver counts against a limit of
// its own: the attempt is used up, and the next one waits at least atLeast.
func RetryNoSoonerThan(err error, atLeast time.Duration) error {
	if err == nil {
		return nil
	}
	return &delayedRetryError{cause: err, atLeast: atLeast}
}

// MinimumRetryDelay is the lower bound attached by RetryNoSoonerThan.
// A parent delivery can retain it when a child failure is sanitized.
func MinimumRetryDelay(err error) time.Duration {
	var delayed *delayedRetryError
	if errors.As(err, &delayed) {
		return delayed.atLeast
	}
	return 0
}

// DeliveryDeferredError means the worker could not start its receiver effect
// because a local operator-controlled prerequisite is temporarily closed. ELI5:
// this is a pause, not a failed attempt. The outbox keeps the row pending and
// refunds the claim attempt so a long tenant seal cannot consume the dead-letter
// budget before an operator unseals it.
type DeliveryDeferredError struct {
	cause    error
	resumeAt time.Time
}

func (e *DeliveryDeferredError) Error() string { return "outbox delivery deferred" }
func (e *DeliveryDeferredError) Unwrap() error { return e.cause }

// DeferDelivery marks err as a retry-budget-neutral delivery pause. Callers must
// use it only before receiver I/O begins; otherwise refunding the attempt could
// hide an ambiguous external side effect.
func DeferDelivery(err error) error {
	if err == nil || IsDeliveryDeferred(err) {
		return err
	}
	return &DeliveryDeferredError{cause: err}
}

// DeferDeliveryUntil pauses a no-I/O delivery until a known native deadline.
// The outbox preserves its retry budget and schedules no earlier than resumeAt.
func DeferDeliveryUntil(err error, resumeAt time.Time) error {
	if err == nil {
		return nil
	}
	if resumeAt.IsZero() {
		return DeferDelivery(err)
	}
	return &DeliveryDeferredError{cause: err, resumeAt: resumeAt.UTC()}
}

func deferredResumeAt(err error) time.Time {
	var deferred *DeliveryDeferredError
	if errors.As(err, &deferred) {
		return deferred.resumeAt
	}
	return time.Time{}
}

// IsDeliveryDeferred reports whether a handler explicitly proved that receiver
// I/O did not begin and the claim may be retried without consuming an attempt.
func IsDeliveryDeferred(err error) bool {
	var deferred *DeliveryDeferredError
	return errors.As(err, &deferred)
}

// DefiniteNoEffectError proves that a failed delivery returned before receiver
// I/O began. Only this proof lets a domain terminal callback turn retry
// exhaustion into a permanent failed fact. A timeout, lost response, or ordinary
// transport error is deliberately NOT this type because the receiver may already
// have committed the operation.
type DefiniteNoEffectError struct{ cause error }

func (e *DefiniteNoEffectError) Error() string {
	if e.cause == nil {
		return "outbox delivery had no external effect"
	}
	return e.cause.Error()
}
func (e *DefiniteNoEffectError) Unwrap() error { return e.cause }

// DefiniteNoEffect marks a pre-I/O failure. Callers must not use it after opening
// a receiver request; doing so could let a newer ordered command overtake an old
// write whose response was merely lost.
func DefiniteNoEffect(err error) error {
	if err == nil || IsDefiniteNoEffect(err) {
		return err
	}
	return &DefiniteNoEffectError{cause: err}
}

// NoRequestSentError proves that this one delivery attempt wrote no request to
// the receiver (a connect, DNS, TLS or egress-policy refusal, or a missing
// configuration found before any send). It releases only this attempt's
// receiver-pending marker. It deliberately says nothing about the row: an
// earlier attempt may have reached the receiver, so unlike DefiniteNoEffect it
// never lets a terminal callback record a permanent failed fact, and it still
// counts toward the destination's circuit because an unreachable receiver is a
// health signal.
type NoRequestSentError struct{ cause error }

func (e *NoRequestSentError) Error() string {
	if e.cause == nil {
		return "outbox delivery sent no request"
	}
	return e.cause.Error()
}
func (e *NoRequestSentError) Unwrap() error { return e.cause }

// NoRequestSent marks err as a failure of an attempt that sent nothing.
func NoRequestSent(err error) error {
	if err == nil || IsNoRequestSent(err) {
		return err
	}
	return &NoRequestSentError{cause: err}
}

// IsNoRequestSent reports whether err carries the per-attempt proof.
func IsNoRequestSent(err error) bool {
	var none *NoRequestSentError
	return errors.As(err, &none)
}

// ReceiverRepliedError marks a delivery failure for which the receiver
// answered: it handled or refused the request, so no executor is left running
// on its side. Only notification destinations may report it; a CA, a secret
// store or an agent that answers with an error may still be executing.
type ReceiverRepliedError struct{ cause error }

func (e *ReceiverRepliedError) Error() string {
	if e.cause == nil {
		return "receiver replied"
	}
	return e.cause.Error()
}
func (e *ReceiverRepliedError) Unwrap() error { return e.cause }

// ReceiverReplied marks err as a failure the receiver answered. The row keeps
// its normal retry and failure policy; only the receiver-pending marker is
// settled.
func ReceiverReplied(err error) error {
	if err == nil || IsReceiverReplied(err) {
		return err
	}
	return &ReceiverRepliedError{cause: err}
}

// IsReceiverReplied reports whether err carries the typed reply proof.
func IsReceiverReplied(err error) bool {
	var replied *ReceiverRepliedError
	return errors.As(err, &replied)
}

// IsDefiniteNoEffect reports whether the delivery path supplied the typed proof.
func IsDefiniteNoEffect(err error) bool {
	var definite *DefiniteNoEffectError
	return errors.As(err, &definite)
}

// Expedite makes a command that is waiting for its time due now.
func (o *Outbox) Expedite(ctx context.Context, tenantID, idempotencyKey string) error {
	return o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox SET next_attempt_at = $3
			WHERE tenant_id = $1 AND idempotency_key = $2 AND status = 'pending' AND next_attempt_at > $3`,
			tenantID, idempotencyKey, o.clockNow())
		return err
	})
}

// Outbox implements AN-6: external calls are recorded in the same transaction as
// the state change that triggers them (Enqueue), and a separate worker performs
// them (Dispatch). This gives at-least-once delivery; an idempotent Handler makes
// the net effect exactly-once. The internal/outboxgc retention sweep bounds the
// table by reclaiming delivered rows past a retention window (SPINE-003); it lives
// outside this repository package because it is a deliberate cross-tenant system
// operation, like the idempotency-key GC.
type Outbox struct {
	refused                   bool
	activeDeliveries          atomic.Int64
	finishedDeliveries        atomic.Uint64
	excludedDestinations      []string
	agentOnlyDestinations     []string
	callBoundedDestinations   map[string]bool
	tenantServiceCheck        tenancy.ServiceCheck
	store                     *store.Store
	backoff                   func(attempts int) time.Duration
	jitter                    func(time.Duration) time.Duration
	now                       func() time.Time
	maxAttempts               int
	leaseTTL                  time.Duration
	deliveryTimeout           time.Duration
	destinationTimeouts       map[string]time.Duration
	deliveryTimeoutObserver   func(Message)
	maxInFlightPerDestination int
	waiting                   *waitingDestination
	resumableDestinations     []string
	maxInFlightPerTenant      int
	workerID                  string

	circuitMu               sync.Mutex
	circuits                map[circuitKey]*outboxCircuit
	circuitFailureThreshold int
	circuitOpenDuration     time.Duration
	circuitObserver         func(CircuitTransition)

	noReceiverMu     sync.Mutex
	noReceiverLogged map[string]time.Time // tenant: when the log last said that it has no channel
}

// noReceiverLogInterval is how often the log says that a tenant's notifications have no
// channel. Every waiting notice asks again every few minutes, and a tenant that never
// adds a channel filled the log with thousands of lines an hour.
const noReceiverLogInterval = time.Hour

func (o *Outbox) saysNoReceiver(tenantID string) bool {
	o.noReceiverMu.Lock()
	defer o.noReceiverMu.Unlock()
	now := o.clockNow()
	if last, said := o.noReceiverLogged[tenantID]; said && now.Sub(last) < noReceiverLogInterval {
		return false
	}
	if o.noReceiverLogged == nil {
		o.noReceiverLogged = map[string]time.Time{}
	}
	o.noReceiverLogged[tenantID] = now
	return true
}

// Option configures an Outbox.
type Option func(*Outbox)

// WithExcludedDestinations confines every claim and lease-recovery call made
// through this box. Per-call scopes cannot re-enable an excluded destination.
// It does not prevent another independently admitted box from owning that work.
func WithExcludedDestinations(destinations ...string) Option {
	return func(o *Outbox) { o.excludedDestinations = append([]string(nil), destinations...) }
}

// WithAgentOnlyDestinations leaves these pending jobs for agent claims.
// Keep lease recovery active so a crash during an upgrade cannot strand a
// job claimed by an earlier control-plane worker in the processing state.
func WithAgentOnlyDestinations(destinations ...string) Option {
	return func(o *Outbox) { o.agentOnlyDestinations = append([]string(nil), destinations...) }
}

// IsCallBounded reports whether destination was declared call-bounded on this
// box, so served wiring can be checked against the intended set.
func (o *Outbox) IsCallBounded(destination string) bool {
	return o.callBoundedDestinations[destination]
}

// WithCallBoundedDestinations declares destinations whose handler does all of
// its work inside the Deliver call: it spawns no work that outlives the call and
// makes no remote request whose execution continues after the call returns, and
// its effects are idempotent per outbox key. For these a returned error, of any
// kind, proves this invocation stopped, so its durable receiver-pending token is
// released at return. Only an invocation that never returns (a crashed or
// stalled worker) keeps its token, which is the case the token exists for. Do not
// list a destination that calls a remote receiver or an agent: a timed-out
// remote call may still be executing, and a later retry succeeding does not
// prove otherwise.
func WithCallBoundedDestinations(destinations ...string) Option {
	return func(o *Outbox) {
		o.callBoundedDestinations = make(map[string]bool, len(destinations))
		for _, destination := range destinations {
			o.callBoundedDestinations[destination] = true
		}
	}
}

// WithTenantServiceCheck refuses new deliveries for a paused tenant without
// spending its retry budget. Resume makes the same pending intent eligible.
func WithTenantServiceCheck(check tenancy.ServiceCheck) Option {
	return func(o *Outbox) { o.tenantServiceCheck = check }
}

// WithBackoff sets the delay before a failed entry becomes eligible for retry,
// as a function of the new attempt count.
func WithBackoff(f func(attempts int) time.Duration) Option {
	return func(o *Outbox) { o.backoff = f }
}

// WithRetryJitter sets the jitter applied to the base retry backoff. It is mainly
// useful for deterministic tests; production uses bounded random jitter.
func WithRetryJitter(f func(time.Duration) time.Duration) Option {
	return func(o *Outbox) {
		if f != nil {
			o.jitter = f
		}
	}
}

// WithNow injects the worker clock. It is used by deterministic retry/circuit
// tests; production uses time.Now.
func WithNow(f func() time.Time) Option {
	return func(o *Outbox) {
		if f != nil {
			o.now = f
		}
	}
}

// WithMaxAttempts sets how many attempts an entry gets before it is dead-lettered
// (marked failed and no longer dispatched).
func WithMaxAttempts(n int) Option {
	return func(o *Outbox) { o.maxAttempts = n }
}

// WithLeaseTTL sets how long a claimed row may remain processing before another
// worker can recover it. A non-positive value leaves the production default.
func WithLeaseTTL(n time.Duration) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.leaseTTL = n
		}
	}
}

// WithDeliveryRefused makes an Outbox that claims and delivers nothing, whoever
// asks. A rehearsal copy holds the work of another installation: what waits in it
// stays as it is.
func WithDeliveryRefused() Option {
	return func(o *Outbox) { o.refused = true }
}

// WithDeliveryTimeout sets the per-message deadline for the external call made
// by Dispatch. A non-positive value leaves the production default.
func WithDeliveryTimeout(n time.Duration) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.deliveryTimeout = n
		}
	}
}

// WithDestinationDeliveryTimeout gives one destination its own deadline, for work
// that takes long by nature, such as reading every certificate of an account. The
// claim's lease follows the delivery, so another replica takes over a worker that
// died within one lease, whatever the deadline.
func WithDestinationDeliveryTimeout(destination string, n time.Duration) Option {
	return func(o *Outbox) {
		if n > 0 {
			if o.destinationTimeouts == nil {
				o.destinationTimeouts = map[string]time.Duration{}
			}
			o.destinationTimeouts[destination] = n
		}
	}
}

// DeliveryTimeout is how long a delivery to destination may take, so that the wiring of a
// server can be checked.
func (o *Outbox) DeliveryTimeout(destination string) time.Duration {
	return o.deliveryTimeoutFor(destination)
}

func (o *Outbox) deliveryTimeoutFor(destination string) time.Duration {
	if n, ok := o.destinationTimeouts[destination]; ok {
		return n
	}
	return o.deliveryTimeout
}

// WithDeliveryTimeoutObserver records delivery deadline expirations without
// coupling the orchestrator package to a concrete metrics implementation.
func WithDeliveryTimeoutObserver(f func(Message)) Option {
	return func(o *Outbox) { o.deliveryTimeoutObserver = f }
}

// WithCircuitBreaker sets the consecutive-failure threshold and open duration for
// a tenant/destination circuit. A non-positive threshold disables the circuit.
func WithCircuitBreaker(failureThreshold int, openFor time.Duration) Option {
	return func(o *Outbox) {
		o.circuitFailureThreshold = failureThreshold
		if openFor > 0 {
			o.circuitOpenDuration = openFor
		}
	}
}

// WithCircuitObserver records circuit transitions without coupling this package to
// a concrete metrics implementation.
func WithCircuitObserver(f func(CircuitTransition)) Option {
	return func(o *Outbox) { o.circuitObserver = f }
}

// WithMaxInFlightPerDestination caps concurrently processing rows for one
// tenant/effective receiver lane. This prevents one down CA/connector/webhook
// from occupying every outbox worker without coupling a same-named receiver in
// another tenant to that tenant's capacity.
func WithMaxInFlightPerDestination(n int) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.maxInFlightPerDestination = n
		}
	}
}

// WithMaxInFlightPerTenant caps concurrently processing rows for one tenant so a
// noisy tenant leaves outbox capacity for unrelated tenants.
func WithMaxInFlightPerTenant(n int) Option {
	return func(o *Outbox) {
		if n > 0 {
			o.maxInFlightPerTenant = n
		}
	}
}

// WithWorkerID sets the lease owner written to claimed rows. It is mainly useful
// for deterministic tests and diagnostics; production callers can use the default.
func WithWorkerID(id string) Option {
	return func(o *Outbox) {
		if id != "" {
			o.workerID = id
		}
	}
}

// NewOutbox returns an Outbox backed by the given store. By default it retries
// with capped exponential backoff plus jitter and dead-letters after 10 attempts.
func NewOutbox(s *store.Store, opts ...Option) *Outbox {
	o := &Outbox{
		store:                     s,
		backoff:                   defaultOutboxBackoff,
		jitter:                    defaultOutboxJitter,
		now:                       time.Now,
		maxAttempts:               10,
		leaseTTL:                  30 * time.Second,
		deliveryTimeout:           25 * time.Second,
		maxInFlightPerDestination: 1,
		maxInFlightPerTenant:      2,
		workerID:                  fmt.Sprintf("outbox-%d", time.Now().UTC().UnixNano()),
		circuits:                  make(map[circuitKey]*outboxCircuit),
		circuitFailureThreshold:   3,
		circuitOpenDuration:       30 * time.Second,
	}
	for _, opt := range opts {
		opt(o)
	}
	return o
}

func defaultOutboxBackoff(attempts int) time.Duration {
	const capDelay = 5 * time.Minute
	if attempts <= 0 {
		return time.Second
	}
	delay := time.Second
	for i := 1; i < attempts; i++ {
		if delay >= capDelay/2 {
			return capDelay
		}
		delay *= 2
	}
	if delay > capDelay {
		return capDelay
	}
	return delay
}

func defaultOutboxJitter(base time.Duration) time.Duration {
	if base <= 0 {
		return 0
	}
	floor := base / 2
	span := base - floor
	if span <= 0 {
		return base
	}
	return floor + time.Duration(rand.Int63n(int64(span)+1)) // #nosec G404 -- retry backoff jitter, not a security decision (CWE-338)
}

func (o *Outbox) clockNow() time.Time { return o.now().UTC() }

// placeInQueue moves a new row to the queue position its entry asks for.
func placeInQueue(ctx context.Context, tx pgx.Tx, e Entry) error {
	if e.NotBefore.IsZero() {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE outbox SET next_attempt_at = $3 WHERE tenant_id = $1 AND idempotency_key = $2`,
		e.TenantID, e.IdempotencyKey, e.NotBefore.UTC()); err != nil {
		return fmt.Errorf("orchestrator: place outbox row: %w", err)
	}
	return nil
}

// Enqueue records an outbox entry on the caller's transaction, so the intent is
// durable iff the state change it accompanies commits (AN-6). It returns the new
// entry's id.
func (o *Outbox) Enqueue(ctx context.Context, tx pgx.Tx, e Entry) (int64, error) {
	if err := refuseBesideOrderedRollout(ctx, tx, e); err != nil {
		return 0, err
	}
	lane := effectiveOutboxLane(e.Destination, e.EffectLane)
	var id int64
	err := tx.QueryRow(ctx,
		`INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
		 VALUES ($1, $2, $3, $4, $5, $6, nullif($7, '')::uuid)
		 RETURNING id`,
		e.TenantID, e.Destination, e.Payload, e.IdempotencyKey, lane, e.RequiredAgentRole, e.RequiredAgentID).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("orchestrator: enqueue outbox: %w", err)
	}
	if err := placeInQueue(ctx, tx, e); err != nil {
		return 0, err
	}
	return id, nil
}

// EnqueueIfAbsent records an outbox entry on the caller's transaction ONLY if no
// entry with the same (tenant_id, idempotency_key) already exists, and reports
// whether it inserted (SPINE-011). It is the idempotent enqueue the reconciliation
// pass uses to heal a side effect that an append-then-project crash never recorded:
// the inline Transition path enqueues with IdempotencyKey = the lifecycle event's
// globally-unique ID, so an event whose effect already landed is left untouched,
// and one whose effect was lost is enqueued exactly once. The conditional insert is
// atomic within the caller's transaction, so two concurrent reconcilers cannot both
// insert the same key. It runs under the tenant's RLS context, like Enqueue.
func (o *Outbox) EnqueueIfAbsent(ctx context.Context, tx pgx.Tx, e Entry) (inserted bool, err error) {
	if err := refuseBesideOrderedRollout(ctx, tx, e); err != nil {
		return false, err
	}
	lane := effectiveOutboxLane(e.Destination, e.EffectLane)
	if e.ReservedID < 0 {
		return false, fmt.Errorf("orchestrator: negative reserved outbox id")
	}
	// READ COMMITTED does not make INSERT ... WHERE NOT EXISTS safe when two
	// transactions start together: each snapshot can see "absent" and both can
	// insert. Serialize only this tenant/key pair for the lifetime of the caller's
	// transaction. The tenant is part of the lock identity, preserving AN-1 while
	// allowing the same receiver key in different tenants to proceed independently.
	// The lock and the insert share one round trip: they stay two statements, so the
	// insert takes its snapshot only after the lock is granted.
	// Build the queries at the send site. The batch cannot escape to a pool
	// or another connection, even when the caller reserves the row ID.
	lock := &pgx.QueuedQuery{
		SQL:       `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		Arguments: []any{"outbox-enqueue-if-absent\x1f" + e.TenantID + "\x1f" + e.IdempotencyKey},
	}
	args := []any{e.TenantID, e.Destination, e.Payload, e.IdempotencyKey, lane, e.RequiredAgentRole, e.RequiredAgentID}
	var results pgx.BatchResults
	if e.ReservedID != 0 {
		results = tx.SendBatch(ctx, &pgx.Batch{QueuedQueries: []*pgx.QueuedQuery{
			lock,
			{SQL: `INSERT INTO outbox (id, tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
		 OVERRIDING SYSTEM VALUE
		 SELECT $8, $1, $2, $3, $4, $5, $6, nullif($7, '')::uuid
		 WHERE NOT EXISTS (
		     SELECT 1 FROM outbox WHERE tenant_id = $1 AND idempotency_key = $4
		 )`, Arguments: append(args, e.ReservedID)},
		}})
	} else {
		results = tx.SendBatch(ctx, &pgx.Batch{QueuedQueries: []*pgx.QueuedQuery{
			lock,
			{SQL: `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, required_agent_role, required_agent_id)
		 SELECT $1, $2, $3, $4, $5, $6, nullif($7, '')::uuid
		 WHERE NOT EXISTS (
		     SELECT 1 FROM outbox WHERE tenant_id = $1 AND idempotency_key = $4
		 )`, Arguments: args},
		}})
	}
	if _, lockErr := results.Exec(); lockErr != nil {
		_ = results.Close()
		return false, fmt.Errorf("orchestrator: lock enqueue-if-absent outbox: %w", lockErr)
	}
	tag, err := results.Exec()
	if closeErr := results.Close(); err == nil {
		err = closeErr
	}
	if err == nil && tag.RowsAffected() > 0 {
		err = placeInQueue(ctx, tx, e)
	}
	if err != nil {
		return false, fmt.Errorf("orchestrator: enqueue-if-absent outbox: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}

	// A raw idempotency key identifies one exact receiver command, not merely one
	// row. Returning an unrelated row here makes a mutation look queued while a
	// different subsystem, destination, or payload will actually execute. Compare
	// the durable command before reporting a replay; callers may then safely use
	// the outbox itself as the post-response-cache idempotency authority.
	var destination, existingLane, existingRole, existingAgentID string
	var existingID int64
	var duplicate bool
	var payload []byte
	if err := tx.QueryRow(ctx,
		`SELECT o.id, o.destination, o.payload, COALESCE(NULLIF(o.effect_lane, ''), o.destination),
		        COALESCE(o.required_agent_role, ''), COALESCE(o.required_agent_id::text, ''),
		        EXISTS (SELECT 1 FROM outbox other
		                WHERE other.tenant_id = $1 AND other.idempotency_key = $2 AND other.id <> o.id)
		   FROM outbox o
		  WHERE o.tenant_id = $1 AND o.idempotency_key = $2
		  ORDER BY o.id
		  LIMIT 1`,
		e.TenantID, e.IdempotencyKey).Scan(&existingID, &destination, &payload, &existingLane, &existingRole, &existingAgentID, &duplicate); err != nil {
		return false, fmt.Errorf("orchestrator: load enqueue-if-absent outbox replay: %w", err)
	}
	if duplicate {
		return false, fmt.Errorf("%w: outbox replay found duplicate receiver keys", store.ErrIdempotencyConflict)
	}
	if (e.ReservedID != 0 && existingID != e.ReservedID) ||
		destination != e.Destination || existingLane != lane || !bytes.Equal(payload, e.Payload) ||
		existingRole != e.RequiredAgentRole || existingAgentID != e.RequiredAgentID {
		return false, &OutboxCommandConflictError{
			TenantID: e.TenantID, IdempotencyKey: e.IdempotencyKey,
			ExistingOutboxID: existingID, ExistingDestination: destination,
			ExistingEffectLane: existingLane, ExistingPayloadSHA256: trstcrypto.SHA256Hex(payload),
			ExistingRequiredAgentRole: existingRole, ExistingRequiredAgentID: existingAgentID,
			CandidateDestination: e.Destination, CandidateEffectLane: lane,
			CandidatePayloadSHA256:     trstcrypto.SHA256Hex(e.Payload),
			CandidateRequiredAgentRole: e.RequiredAgentRole, CandidateRequiredAgentID: e.RequiredAgentID,
		}
	}
	return false, nil
}

// rewriteCanonicalIfPresent replaces only the executable payload of the exact
// tenant/idempotency-key command after a privacy history rewrite. Delivery state,
// attempts, receipts, and scheduling stay untouched. The same advisory lock as
// EnqueueIfAbsent closes the missing-row/reconciliation race.
//
// A processing row is never rewritten: a worker may already hold its old bytes
// outside PostgreSQL. The erasure must retry after that claim finishes so success
// never means raw personal data is still executing in another address space.
func (o *Outbox) rewriteCanonicalIfPresent(ctx context.Context, tx pgx.Tx, e Entry) (bool, error) {
	lane := effectiveOutboxLane(e.Destination, e.EffectLane)
	if _, err := tx.Exec(ctx,
		`SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
		"outbox-enqueue-if-absent\x1f"+e.TenantID+"\x1f"+e.IdempotencyKey); err != nil {
		return false, fmt.Errorf("orchestrator: lock canonical outbox rewrite: %w", err)
	}

	var (
		existingID, duplicateCount                       int64
		destination, existingLane, existingRole, agentID string
		status                                           string
		payload                                          []byte
	)
	err := tx.QueryRow(ctx,
		`SELECT o.id, o.destination, o.payload,
		        COALESCE(NULLIF(o.effect_lane, ''), o.destination),
		        COALESCE(o.required_agent_role, ''),
		        COALESCE(o.required_agent_id::text, ''), o.status,
		        (SELECT count(*) FROM outbox duplicates
		          WHERE duplicates.tenant_id = $1 AND duplicates.idempotency_key = $2)
		   FROM outbox o
		  WHERE o.tenant_id = $1 AND o.idempotency_key = $2
		  ORDER BY o.id
		  LIMIT 1
		  FOR UPDATE OF o`, e.TenantID, e.IdempotencyKey).Scan(
		&existingID, &destination, &payload, &existingLane, &existingRole,
		&agentID, &status, &duplicateCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("orchestrator: load canonical outbox rewrite target: %w", err)
	}
	if duplicateCount != 1 {
		return false, fmt.Errorf("%w: canonical outbox rewrite found duplicate receiver keys", store.ErrIdempotencyConflict)
	}
	if destination != e.Destination || existingLane != lane || existingRole != e.RequiredAgentRole || agentID != e.RequiredAgentID {
		return false, &OutboxCommandConflictError{
			TenantID: e.TenantID, IdempotencyKey: e.IdempotencyKey,
			ExistingOutboxID: existingID, ExistingDestination: destination,
			ExistingEffectLane: existingLane, ExistingPayloadSHA256: trstcrypto.SHA256Hex(payload),
			ExistingRequiredAgentRole: existingRole, ExistingRequiredAgentID: agentID,
			CandidateDestination: e.Destination, CandidateEffectLane: lane,
			CandidatePayloadSHA256:     trstcrypto.SHA256Hex(e.Payload),
			CandidateRequiredAgentRole: e.RequiredAgentRole, CandidateRequiredAgentID: e.RequiredAgentID,
		}
	}
	if status == "processing" {
		return false, ErrOutboxLeaseHeld
	}
	if bytes.Equal(payload, e.Payload) {
		return true, nil
	}
	command, err := tx.Exec(ctx,
		`UPDATE outbox SET payload = $3 WHERE tenant_id = $1 AND id = $2`,
		e.TenantID, existingID, e.Payload)
	if err != nil {
		return false, fmt.Errorf("orchestrator: rewrite canonical outbox payload: %w", err)
	}
	if command.RowsAffected() != 1 {
		return false, fmt.Errorf("orchestrator: canonical outbox rewrite target disappeared")
	}
	return true, nil
}

func effectiveOutboxLane(destination, lane string) string {
	lane = strings.TrimSpace(lane)
	if lane == "" {
		return destination
	}
	return lane
}

func tenantEffectiveOutboxLaneKey(tenantID, destination, lane string) string {
	return circuitKey{
		tenantID:    tenantID,
		destination: effectiveOutboxLane(destination, lane),
	}.string()
}

// Dispatch performs entries that are due now, one leased row at a time, and
// returns how many it attempted. A Handler failure is not a Dispatch error: it is
// recorded on the row (attempts, last_error, next_attempt_at) for a later retry,
// or dead-lettered once the attempt cap is reached. Only a database/transport
// fault aborts Dispatch.
//
// Entries scheduled into the future (a failed entry serving its backoff) and
// entries already handled in this run are skipped, so one Dispatch call drains the
// currently-due backlog without spinning on a zero-backoff failure. Fairness is
// round-robin by tenant and effective receiver lane: each round claims at most
// one row per tenant and one row per tenant/lane, then starts a new round if more
// due work remains.
func (o *Outbox) Dispatch(ctx context.Context, h Handler) (int, error) {
	return o.DispatchScoped(ctx, h, DestinationScope{})
}

// DispatchScoped is Dispatch constrained to one destination family. Separate
// family pools call it concurrently; every claim, expired-lease recovery,
// per-tenant in-flight count, and half-open circuit reservation is scoped to the
// same family, so a saturated connector lane cannot suppress another lane.
func (o *Outbox) DispatchScoped(ctx context.Context, h Handler, scope DestinationScope) (int, error) {
	return o.DispatchScopedFanOut(ctx, h, scope, nil)
}

// DispatchScopedFanOut is DispatchScoped that calls claimed, when set, before
// each delivery. A family whose deliveries wait for hours starts its next
// sweep there, so that one waiting row does not hold back the rows behind it.
func (o *Outbox) DispatchScopedFanOut(ctx context.Context, h Handler, scope DestinationScope, claimed func()) (int, error) {
	var err error
	if scope, err = o.constrainScope(scope); err != nil {
		return 0, err
	}
	cutoff := o.clockNow()
	seenTenants := make(map[string]bool)
	seenTenantLanes := make(map[string]bool)
	processed := 0
	for {
		claim, found, err := o.claimOne(ctx, cutoff, seenTenants, seenTenantLanes, scope)
		if err != nil {
			return processed, err
		}
		if !found {
			if len(seenTenants) == 0 && len(seenTenantLanes) == 0 {
				break
			}
			seenTenants = make(map[string]bool)
			seenTenantLanes = make(map[string]bool)
			continue
		}

		seenTenants[claim.msg.TenantID] = true
		seenTenantLanes[tenantEffectiveOutboxLaneKey(claim.msg.TenantID, claim.msg.Destination, claim.msg.EffectLane)] = true
		processed++
		if claimed != nil {
			claimed()
		}
		if err := o.dispatchClaim(ctx, h, claim); err != nil {
			return processed, err
		}
	}
	return processed, nil
}

// DispatchOneScoped attempts at most one currently due row from one destination
// family. It is the exact primitive for a caller already holding one durable
// command receipt: unlike DispatchScoped, it does not perform a second empty-queue
// sweep merely to prove that unrelated work is absent.
func (o *Outbox) DispatchOneScoped(ctx context.Context, h Handler, scope DestinationScope) (bool, error) {
	var err error
	if scope, err = o.constrainScope(scope); err != nil {
		return false, err
	}
	claim, claimed, err := o.claimOne(ctx, o.clockNow(), map[string]bool{}, map[string]bool{}, scope)
	if err != nil || !claimed {
		return claimed, err
	}
	return true, o.dispatchClaim(ctx, h, claim)
}

// HasOpenWork reports whether a sweep of any family could find something to claim: a
// row that waits for delivery, or one whose worker let its lease run out.
func (o *Outbox) HasOpenWork(ctx context.Context) (open bool, err error) {
	batch := &pgx.Batch{}
	batch.Queue(
		//trstctl:system-query — the dispatcher serves every tenant, cross-tenant by design; it learns only whether any row is open (AN-1 exemption).
		`SELECT EXISTS (SELECT 1 FROM outbox WHERE status = 'pending')
		     OR EXISTS (SELECT 1 FROM outbox WHERE status = 'processing' AND lease_until <= $1)`, o.clockNow())
	if err := o.store.WithSystemBatch(ctx, batch, func(results pgx.BatchResults) error {
		return results.QueryRow().Scan(&open)
	}); err != nil {
		return false, fmt.Errorf("orchestrator: look for open outbox work: %w", err)
	}
	return open, nil
}

// DeliveryActivity distinguishes a worker handling a claimed row from a worker
// checking an empty queue. A handler can enqueue work in a different family
// before it finishes. Its completion invalidates older empty scans.
func (o *Outbox) DeliveryActivity() (active bool, finished uint64) {
	return o.activeDeliveries.Load() > 0, o.finishedDeliveries.Load()
}

func (o *Outbox) dispatchClaim(ctx context.Context, h Handler, claim claimedOutboxEntry) error {
	o.activeDeliveries.Add(1)
	defer func() {
		o.finishedDeliveries.Add(1)
		o.activeDeliveries.Add(-1)
	}()
	// The lease follows this worker while it waits for a place among the working
	// deliveries, so that the wait spends no attempt.
	releaseWaiting := func() {}
	if o.Waits(claim.msg.Destination) {
		releaseWaiting = o.holdClaim(ctx, claim)
	}
	ctx, leave, refused := o.admitWaiting(ctx, claim)
	defer leave()
	releaseWaiting()
	// The lease follows this worker while it delivers (A98-L1), so load that
	// slows the delivery past one lease does not hand the row to a second
	// delivery. After a wait for a place its deadline counts from now.
	if o.Waits(claim.msg.Destination) && !claim.claimedAt.IsZero() {
		claim.claimedAt = o.clockNow()
	}
	releaseHold := o.holdClaim(ctx, claim)
	defer releaseHold()
	// A probe belongs to this delivery attempt, not its SQL finalization.
	// Cancellation, a failed finalization, or proven no-effect deferral must
	// release that reservation; the durable outbox lease still owns retry timing.
	if probe := claim.halfOpenProbe; probe != nil {
		defer func() {
			o.releaseUnclaimedHalfOpenProbes(map[circuitKey]*circuitProbe{probe.key: probe}, circuitKey{}, o.clockNow(), 0)
		}()
	}
	admitting := ctx
	if o.callBoundedDestinations[claim.msg.Destination] {
		admitting = store.WithKeyDomainAhead(ctx) // signing holds it from start to end
	}
	var deliverErr error
	attemptID := "" // set when this attempt's hold is released with its delivery
	admission := ""
	var workCtx context.Context
	var release func()
	var admissionErr error
	if refused == nil {
		workCtx, release, admissionErr = o.store.BeginTenantService(admitting, claim.msg.TenantID)
	}
	if refused != nil {
		deliverErr = refused
	} else if admissionErr != nil {
		deliverErr = DeferDelivery(admissionErr)
		admission = tenantAdmissionRefusalClass(admissionErr)
	} else {
		defer release()
		ctx = workCtx
		attemptID, deliverErr = o.deliver(ctx, h, claim)
		if errors.Is(deliverErr, errPublicationCancelled) {
			return nil
		}
		if o.callBoundedDestinations[claim.msg.Destination] {
			deliverErr = WaitForOwnSystems(deliverErr)
		}
	}
	if errors.Is(deliverErr, errOutboxClaimLost) {
		// The row was erased or belongs to a newer attempt. This old attempt
		// must neither contact the receiver nor finalize another worker's claim.
		return deliverErr
	}
	deliverErr = expireNoReceiverWait(deliverErr, claim.msg.QueuedAt, o.clockNow())
	if claim.terminalFailure(o.maxAttempts, deliverErr) {
		if terminal, ok := h.(TerminalFailureHandler); ok {
			if err := terminal.DeliverTerminalFailure(ctx, claim.msg, deliverErr); IsDeliveryDeferred(err) {
				// The domain knows this failure is ambiguous. Keep the durable
				// command pending, refund this claim, and preserve its FIFO barrier
				// until reconciliation or a later idempotent retry proves an outcome.
				deliverErr = err
			} else if err != nil {
				destroyDeliveryError(deliverErr)
				return fmt.Errorf("orchestrator: record terminal delivery failure: %w", err)
			}
		}
	}
	finalizeErr := o.finalizeClaim(ctx, claim, attemptID, deliverErr)
	if deliverErr != nil {
		// Delivery errors may contain credential bytes or provider responses.
		// Use the same closed class as durable storage at every level.
		logger := slog.Default()
		class := persistedDeliveryError(deliverErr)
		attrs := []any{"destination", claim.msg.Destination, "attempt", claim.attempts,
			"class", class, "deferred", IsDeliveryDeferred(deliverErr)}
		if admission != "" {
			attrs = append(attrs, "admission", admission)
		}
		if cause := ownDeliveryCause(deliverErr); cause != "" {
			attrs = append(attrs, "cause", cause)
		}
		if facts, ok := notify.ChannelFailureFacts(deliverErr); ok {
			// The host and port the installation is set to use, and the code the receiver answered
			// with. The address of a webhook, a token and the answer's body never get here.
			attrs = append(attrs, "channel", facts.Channel)
			if facts.Target != "" {
				attrs = append(attrs, "target", facts.Target)
			}
			if facts.Detail != "" {
				attrs = append(attrs, "detail", facts.Detail)
			}
		}
		switch {
		case class == managedkeystate.AllocationUnconfirmed:
			logger.Warn("cloud key creation is unconfirmed", attrs...)
		case claim.notNeeded(deliverErr):
			logger.Info("notification not sent: it is no longer needed", attrs...)
		case class == "notification_receiver_not_configured":
			// Nothing is broken: the tenant simply has no notification channel yet.
			// The notice stays pending and delivers once one is configured.
			if o.saysNoReceiver(claim.msg.TenantID) {
				logger.Info("notifications wait: this tenant has no channel for them; add one under Notifications", append(attrs, "tenant_id", claim.msg.TenantID)...)
			}
		case claim.waitsForOwnSystems(deliverErr) && claim.halfOpenProbe != nil:
			// The lane's first attempts said so, and it asks every few seconds.
			logger.Debug("outbox delivery still waits for a system of this installation", attrs...)
		case claim.waitsForOwnSystems(deliverErr):
			logger.Warn("outbox delivery waits for a system of this installation and goes on when it answers", attrs...)
		default:
			logger.Warn("outbox delivery failed", attrs...)
		}
		logger.Debug("outbox delivery error", "destination", claim.msg.Destination, "attempt", claim.attempts, "class", class)
	}
	destroyDeliveryError(deliverErr)
	return finalizeErr
}

// deliver hands one claimed row to its handler. After a success it returns the
// attempt whose hold is still in place, for finalizeClaim to release in the statement
// that records the delivery; every other outcome settles its hold here.
func (o *Outbox) deliver(ctx context.Context, h Handler, claim claimedOutboxEntry) (held string, err error) {
	attemptID := uuid.NewString()
	if err := o.beginRemoteDelivery(ctx, claim, attemptID); err != nil {
		return "", err
	}
	// Check authority after the durable handoff, outside its transaction. The
	// token now blocks a lifecycle transition even if the session disappears.
	// A transition that finished before the handoff is observed here. Keeping
	// this separate also permits a one-connection request pool.
	if err := o.tenantServiceCheck.Check(ctx, claim.msg.TenantID); err != nil {
		return "", DeferDelivery(errors.Join(err, o.completeRemoteDelivery(ctx, claim, attemptID)))
	}
	deliverCtx := ctx
	cancel := func() {}
	timeout := o.deliveryTimeoutFor(claim.msg.Destination)
	if timeout > 0 {
		deliverCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	claim.msg.ReceiverAttemptID = attemptID
	if held, _ := ctx.Value(waiterKey{}).(*waiter); held != nil {
		held.claim, held.attemptID = claim, attemptID
	}
	// Trace every net/http request this attempt makes. A failure that returns
	// before any request byte was written is proof the receiver did nothing,
	// whichever client the handler used (connect, DNS, TLS and egress-policy
	// refusals); anything after the first written byte stays uncertain. This
	// is a per-attempt proof (NoRequestSent), not a row-level DefiniteNoEffect.
	traceCtx, sendTrace := netsec.TraceSend(deliverCtx)
	deliverErr := h.Deliver(traceCtx, claim.msg)
	if sendTrace.BeforeSend(deliverErr) && !IsDeliveryDeferred(deliverErr) {
		deliverErr = NoRequestSent(deliverErr)
	}
	// Only this invocation can release its durable hold. A timeout or generic
	// transport error leaves uncertainty even when a later retry succeeds.
	// Refusing an existing at-most-once claim proves this invocation never ran
	// its receiver callback. Release this new probe's hold, keeping every older
	// unknown invocation intact; ErrEffectIndeterminate alone is not this proof.
	var existingClaim existingAtMostOnceClaimError
	// A call-bounded handler has stopped once Deliver returns, whatever it
	// returned, so its own token can be released; no other invocation's is touched.
	if deliverErr == nil {
		cancel()
		return attemptID, nil
	}
	if IsDefiniteNoEffect(deliverErr) || IsDeliveryDeferred(deliverErr) || errors.As(deliverErr, &existingClaim) ||
		IsReceiverReplied(deliverErr) || IsNoRequestSent(deliverErr) || o.callBoundedDestinations[claim.msg.Destination] {
		if err := o.completeRemoteDelivery(ctx, claim, attemptID); err != nil {
			cancel()
			destroyDeliveryError(deliverErr)
			return "", err
		}
	}
	timedOut := timeout > 0 &&
		ctx.Err() == nil &&
		errors.Is(deliverCtx.Err(), context.DeadlineExceeded) &&
		errors.Is(deliverErr, context.DeadlineExceeded)
	cancel()
	if timedOut {
		if o.deliveryTimeoutObserver != nil {
			o.deliveryTimeoutObserver(claim.msg)
		}
		return "", fmt.Errorf("outbox delivery timed out after %s: %w", timeout, deliverErr)
	}
	return "", deliverErr
}

var errOutboxClaimLost = errors.New("orchestrator: outbox delivery claim is no longer current")

// claimOne recovers expired leases, then marks one fair due row processing in a
// short transaction. The external call happens after this transaction commits, so
// slow destinations do not hold row locks, database transactions, or pool
// connections while the network is blocked. An explicit recovery grant consumed
// before a worker crash is failed, not refunded through lease reclamation.
func (o *Outbox) claimOne(ctx context.Context, cutoff time.Time, seenTenants, seenTenantLanes map[string]bool, scope DestinationScope) (claimedOutboxEntry, bool, error) {
	if o.refused {
		return claimedOutboxEntry{}, false, nil
	}
	now := o.clockNow()
	blockedCircuitKeys, reservedHalfOpen := o.reserveHalfOpenProbes(now, scope)
	batch := &pgx.Batch{}
	resumable := scope.resumable(o.resumableDestinations)
	batch.Queue(
		//trstctl:system-query — cross-tenant by design: lease recovery serves every tenant's rows, and joins each row to its own tenant's claim.
		recoverUnsentDeliveries, now, resumable)
	batch.Queue(
		//trstctl:system-query — lease recovery is a cross-tenant system worker path; expired rows return to their family queue unless their explicit recovery grant was consumed.
		`UPDATE outbox o
		    SET status = CASE WHEN o.retry_attempt_limit > 0 AND o.attempts >= o.retry_attempt_limit THEN 'failed' ELSE 'pending' END,
		        last_error = CASE WHEN o.retry_attempt_limit > 0 AND o.attempts >= o.retry_attempt_limit THEN 'explicit_recovery_attempt_exhausted' ELSE o.last_error END,
		        worker_id = NULL, lease_until = NULL
		  WHERE ((o.status = 'processing' AND o.lease_until <= $1)
		         OR (o.status = 'pending' AND o.retry_attempt_limit > 0 AND o.attempts >= o.retry_attempt_limit))
		    AND (
		        (COALESCE(cardinality($2::text[]), 0) = 0 AND COALESCE(cardinality($4::text[]), 0) = 0)
		        OR o.destination = ANY($4::text[])
		        OR EXISTS (
		            SELECT 1 FROM unnest($2::text[]) AS included(prefix)
		             WHERE left(o.destination, char_length(included.prefix)) = included.prefix
		        )
		    )
		    AND NOT EXISTS (
		        SELECT 1 FROM unnest($3::text[]) AS excluded(prefix)
		         WHERE left(o.destination, char_length(excluded.prefix)) = excluded.prefix
		    )
		    AND NOT EXISTS (
		        SELECT 1 FROM unnest($5::text[]) AS excluded(destination)
		         WHERE o.destination = excluded.destination
		    )`, now, scope.IncludePrefixes, scope.ExcludePrefixes, scope.IncludeDestinations, scope.ExcludeDestinations)

	leaseUntil := now.Add(o.leaseTTL)
	waitingName, waitingPerLane, waitingPerTenant := o.waitingClaimLimits()
	batch.Queue(
		//trstctl:system-query — the dispatcher fairly drains every tenant's due entries; tenant_id is read back and carried in the Message. Cross-tenant by design (AN-1 exemption).
		`WITH candidate AS (
		     SELECT o.id
		       FROM outbox o
		      WHERE o.status = 'pending'
		        -- A live agent lease owns this attempt. Taking it into processing
		        -- here would invalidate signing, lease extension and result reports.
		        -- Completed legacy rows may still need dispatcher finalization.
		        AND (o.claimed_by_agent_id IS NULL OR o.claim_completed_at IS NOT NULL
		             OR o.claim_expires_at < $2)
		        AND (o.retry_attempt_limit = 0 OR o.attempts < o.retry_attempt_limit)
		        AND o.next_attempt_at <= $1
		        -- A row demanding one specific agent (A5: agent.upgrade) can
		        -- never be delivered by the control plane; only ClaimAgentJobs
		        -- may hand it out. Without this predicate the dispatcher would
		        -- sweep it on every tick into a handler that does not exist —
		        -- the exact stamped-but-unenforced defect E1 documented for
		        -- required_agent_role.
		        AND (o.required_agent_id IS NULL OR o.required_agent_id = '`+LedRunControlPlaneID+`'::uuid)
		        -- Leave agent-only work pending even when a caller names its
		        -- destination explicitly. Agent authorization and retry timing
		        -- are enforced separately by ClaimAgentJobs.
		        AND o.destination <> ALL(COALESCE($15::text[], '{}'))
		        AND o.tenant_id::text <> ALL($7::text[])
		        AND (o.tenant_id::text || chr(31) || COALESCE(NULLIF(o.effect_lane, ''), o.destination)) <> ALL($8::text[])
		        AND (o.tenant_id::text || chr(31) || COALESCE(NULLIF(o.effect_lane, ''), o.destination)) <> ALL($9::text[])
		        AND (
		            (COALESCE(cardinality($10::text[]), 0) = 0 AND COALESCE(cardinality($12::text[]), 0) = 0)
		            OR o.destination = ANY($12::text[])
		            OR EXISTS (
		                SELECT 1 FROM unnest($10::text[]) AS included(prefix)
		                 WHERE left(o.destination, char_length(included.prefix)) = included.prefix
		            )
		        )
		        AND NOT EXISTS (
		            SELECT 1 FROM unnest($11::text[]) AS excluded(prefix)
		             WHERE left(o.destination, char_length(excluded.prefix)) = excluded.prefix
		        )
		        AND NOT EXISTS (
		            SELECT 1 FROM unnest($13::text[]) AS excluded(destination)
		             WHERE o.destination = excluded.destination
		        )
		        -- Secret-sync ordering is a separate tenant+target causal fence.
		        -- effect_lane stays target-scoped for bulkheads/circuits; target_order
		        -- prevents a retry in backoff from being overtaken. Migration 0153's
		        -- trigger repeats this check for mixed-version workers whose SQL lacks it.
		        AND (
		            left(o.destination, 12) <> 'secret.sync.'
		            OR EXISTS (
		                SELECT 1
		                  FROM secret_sync_jobs current_sync
			                 WHERE current_sync.tenant_id = o.tenant_id
			                   AND current_sync.outbox_id = o.id
			                   AND current_sync.target_order = o.secret_sync_target_order
			                   AND (
			                       -- Terminal evidence with a pending outbox is the safe
			                       -- append/project-before-finalize crash shape. Its
			                       -- handler performs zero receiver I/O, so cleanup does
			                       -- not wait behind an ambiguous predecessor.
			                       current_sync.status IN ('delivered', 'failed')
			                       OR (
			                           current_sync.status = 'pending'
			                           AND (
			                               o.secret_sync_order_from_event = false
			                               OR EXISTS (
			                                   SELECT 1
			                                     FROM projection_checkpoint checkpoint
			                                    WHERE checkpoint.id = 1
			                                      AND checkpoint.applied_seq >= current_sync.target_order
			                               )
			                           )
				                           AND NOT EXISTS (
				                               SELECT 1
				                                 FROM outbox older_sync_outbox
				                                 LEFT JOIN secret_sync_jobs older_sync_job
				                                   ON older_sync_job.tenant_id = older_sync_outbox.tenant_id
				                                  AND older_sync_job.outbox_id = older_sync_outbox.id
				                                  AND older_sync_job.target_order = older_sync_outbox.secret_sync_target_order
				                                  AND older_sync_outbox.destination = 'secret.sync.' || older_sync_job.target
				                                WHERE older_sync_outbox.tenant_id = o.tenant_id
				                                  AND older_sync_outbox.destination = o.destination
				                                  AND older_sync_outbox.secret_sync_target_order < o.secret_sync_target_order
				                                  -- A missing/malformed job or a command with more
				                                  -- than one receiver-I/O start stays a barrier even
				                                  -- after SQL terminalization. Only one exact,
				                                  -- canonical terminal choice releases successors.
				                                  AND NOT COALESCE(
				                                      (older_sync_job.status = 'delivered'
				                                          AND ((older_sync_outbox.secret_sync_receiver_effect_state = 'effect_possible'
				                                                  AND older_sync_outbox.secret_sync_receiver_io_starts = 1)
				                                               OR older_sync_outbox.secret_sync_receiver_effect_state = 'effect_settled'))
				                                      OR
				                                      (older_sync_job.status = 'failed'
				                                          AND ((older_sync_outbox.secret_sync_receiver_effect_state = 'failure_authorized'
				                                                  AND older_sync_outbox.secret_sync_receiver_io_starts BETWEEN 0 AND 1)
				                                               OR older_sync_outbox.secret_sync_receiver_effect_state = 'failure_reconciled')
				                                          AND older_sync_outbox.secret_sync_failure_detail = older_sync_job.last_error
				                                          AND older_sync_outbox.secret_sync_failure_attempts = older_sync_job.attempts),
				                                      false
				                                  )
				                           )
			                       )
				                   )
		            )
		        )
		        AND (
		            SELECT count(*)
		              FROM outbox p
		             WHERE p.status = 'processing'
		               AND p.tenant_id = o.tenant_id
		               AND COALESCE(NULLIF(p.effect_lane, ''), p.destination) = COALESCE(NULLIF(o.effect_lane, ''), o.destination)
		               AND p.lease_until > $2
		        ) < CASE WHEN o.destination = $18::text AND COALESCE(o.vault_recovery_sha256,'') = '' THEN $19::int ELSE $3::int END
		        AND (
		            SELECT count(*)
		              FROM outbox p
		             WHERE p.status = 'processing'
		               AND p.tenant_id = o.tenant_id
		               AND p.lease_until > $2
		               AND (
		                   (COALESCE(cardinality($10::text[]), 0) = 0 AND COALESCE(cardinality($12::text[]), 0) = 0)
		                   OR p.destination = ANY($12::text[])
		                   OR EXISTS (
		                       SELECT 1 FROM unnest($10::text[]) AS included(prefix)
		                        WHERE left(p.destination, char_length(included.prefix)) = included.prefix
		                   )
		               )
		               AND NOT EXISTS (
		                   SELECT 1 FROM unnest($11::text[]) AS excluded(prefix)
		                    WHERE left(p.destination, char_length(excluded.prefix)) = excluded.prefix
		               )
		               AND NOT EXISTS (
		                   SELECT 1 FROM unnest($13::text[]) AS excluded(destination)
		                    WHERE p.destination = excluded.destination
		               )
		        ) < CASE WHEN o.destination = $18::text AND COALESCE(o.vault_recovery_sha256,'') = '' THEN $20::int ELSE $4::int END
		        AND (
		            -- Secret sync has an immutable event-sequence fence above. Its
		            -- SQL ids can be reversed when two projections commit out of
		            -- order, so applying the generic id-based lane fence as well
		            -- can make each row wait for the other forever.
		            left(o.destination, 12) = 'secret.sync.'
		            OR NOT EXISTS (
		                SELECT 1
		                  FROM outbox older
		                 WHERE older.status = 'pending'
		                   AND older.next_attempt_at <= $1
		                   AND older.tenant_id = o.tenant_id
		                   AND COALESCE(NULLIF(older.effect_lane, ''), older.destination) = COALESCE(NULLIF(o.effect_lane, ''), o.destination)
		                   AND (CASE WHEN older.destination = ANY($17::text[]) THEN older.attempts ELSE 0 END, older.next_attempt_at, older.id)
		                     < (CASE WHEN o.destination = ANY($17::text[]) THEN o.attempts ELSE 0 END, o.next_attempt_at, o.id)
		            )
		        )
		      ORDER BY o.next_attempt_at, o.id
		      FOR UPDATE OF o SKIP LOCKED
		      LIMIT 1
		)
		UPDATE outbox o
		   SET status = 'processing',
		       attempts = o.attempts + 1,
		       worker_id = $5,
		       lease_until = $6,
		       last_error = CASE WHEN o.last_error = ANY($16::text[])
		                               OR (o.destination = 'managedkey.command' AND o.last_error = $21)
		                               OR (o.destination IN ('external-ca.issue','ca.issue')
		                                   AND o.last_error = ANY($14::text[])) THEN o.last_error END
		  FROM candidate
		 WHERE o.id = candidate.id
		 RETURNING o.id, o.tenant_id::text, o.destination, o.payload, o.idempotency_key, o.attempts,
		           COALESCE(NULLIF(o.effect_lane, ''), o.destination),
		           COALESCE(o.required_agent_role, ''),o.retry_attempt_limit,o.created_at,COALESCE(o.vault_recovery_sha256,''),o.outage_attempts`,
		cutoff, now, o.maxInFlightPerDestination, o.maxInFlightPerTenant,
		o.workerID, leaseUntil, mapKeys(seenTenants), mapKeys(seenTenantLanes), blockedCircuitKeys,
		scope.IncludePrefixes, scope.ExcludePrefixes, scope.IncludeDestinations, scope.ExcludeDestinations, enrollmentdiag.ExternalSigningClasses(), o.agentOnlyDestinations, store.WaitingClasses(), freshFirstDestinations,
		waitingName, waitingPerLane, waitingPerTenant, managedkeystate.AllocationUnconfirmed)
	// Nothing the worker learns from the claim would stop its commit, so the recovery,
	// the claim and COMMIT are one round trip.
	var claim claimedOutboxEntry
	claimed := false
	//
	// Nor does it wait for the disk: before the claim is acted on, the attempt is
	// retained by a commit that does (beginRemoteDelivery).
	err := o.store.WithSystemBatch(store.LeaveFlushToDelivery(ctx), batch, func(results pgx.BatchResults) error {
		for range 2 {
			if _, err := results.Exec(); err != nil {
				return fmt.Errorf("orchestrator: recover expired outbox leases: %w", err)
			}
		}
		err := results.QueryRow().Scan(&claim.id, &claim.msg.TenantID, &claim.msg.Destination, &claim.msg.Payload, &claim.msg.IdempotencyKey, &claim.attempts, &claim.msg.EffectLane, &claim.msg.RequiredAgentRole, &claim.retryAttemptLimit, &claim.msg.QueuedAt, &claim.msg.VaultRecoverySHA256, &claim.outageAttempts)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("orchestrator: claim outbox: %w", err)
		}
		claimed = true
		return nil
	})
	if err != nil || !claimed {
		o.releaseUnclaimedHalfOpenProbes(reservedHalfOpen, circuitKey{}, now, circuitUnclaimedProbeBackoff)
		return claimedOutboxEntry{}, false, err
	}
	claim.msg.ID = claim.id
	claim.msg.Attempts = claim.attempts
	claim.claimedAt = now
	key := circuitKey{tenantID: claim.msg.TenantID, destination: effectiveOutboxLane(claim.msg.Destination, claim.msg.EffectLane)}
	claim.halfOpenProbe = reservedHalfOpen[key]
	o.releaseUnclaimedHalfOpenProbes(reservedHalfOpen, key, now, circuitUnclaimedProbeBackoff)
	return claim, true, nil
}

// TakeOverLocalWork ends the leases of other workers on work that ends inside this
// installation, and returns how many there were. A new leader calls it: only the leader
// delivers, so the worker of such a row has gone, and until its lease ran out the row would
// hold its lane, and with it every other certificate request of the tenant. Should that worker
// still finish, nothing happens twice, see WithCallBoundedDestinations. A delivery to a
// receiver outside keeps its lease.
func (o *Outbox) TakeOverLocalWork(ctx context.Context) (int64, error) {
	destinations := mapKeys(o.callBoundedDestinations)
	tag, err := o.store.ExecSystem(ctx,
		//trstctl:system-query — cross-tenant by design: the new leader serves the interrupted work of every tenant; no row is read.
		`UPDATE outbox SET lease_until = $1
		  WHERE status = 'processing' AND lease_until > $1 AND worker_id <> $2 AND destination = ANY($3::text[])`,
		o.clockNow(), o.workerID, destinations)
	if err != nil {
		return 0, fmt.Errorf("orchestrator: take over interrupted local work: %w", err)
	}
	return tag.RowsAffected(), nil
}

func mapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// finalizeClaim records the result in a second short transaction. If the worker
// dies after delivery but before this update, the lease expires and another worker
// redelivers with the same idempotency key.
//
// Each outcome is one UPDATE in a system transaction whose BEGIN travels with
// it in one round trip; COMMIT follows only once the update is seen to hold
// the lease (CI-L37 d′).
func (o *Outbox) finalizeClaim(ctx context.Context, claim claimedOutboxEntry, attemptID string, deliverErr error) error {
	if deliverErr != nil {
		deferred := IsDeliveryDeferred(deliverErr)
		status := "pending"
		if claim.terminalFailure(o.maxAttempts, deliverErr) {
			status = "failed"
			if claim.notNeeded(deliverErr) {
				status = store.OutboxCanceled
			}
		}
		waits := claim.waitsForOwnSystems(deliverErr)
		now := o.clockNow()
		delay := max(o.retryDelay(claim.attempts-claim.outageAttempts), MinimumRetryDelay(deliverErr))
		if waits {
			delay = min(delay, ownOutageRecheck)
		}
		// A notice with no channel yet is not a failure: its attempt is given back,
		// like a deferred one, and it looks again when a channel is added.
		receiverWait := isReceiverWait(deliverErr)
		if receiverWait {
			delay = noReceiverRecheck
		}
		next := now.Add(delay)
		resume, forTarget := targetWaitOf(deliverErr)
		if forTarget {
			next = resume
		}
		if deferred && deferredResumeAt(deliverErr).After(next) {
			next = deferredResumeAt(deliverErr)
		}
		err := o.store.WithSystemFirst(ctx,
			`UPDATE outbox
			    SET attempts = CASE WHEN $7 THEN GREATEST(attempts - 1, 0) ELSE attempts END,
			        outage_attempts = outage_attempts + CASE WHEN $9 THEN 1 ELSE 0 END,
			        last_error = CASE
			          -- A retry can require a new lease or a temporary wait.
			          -- Neither resolves a previously unconfirmed creation.
			          WHEN destination = 'managedkey.command' AND last_error = $12 AND $6 = 'pending' THEN last_error
			          WHEN destination IN ('external-ca.issue','ca.issue') AND last_error = ANY($8::text[])
			           AND ($9 OR $4 IN ('external_delivery_failed','external_delivery_timeout','external_delivery_canceled','delivery_deferred'))
			          THEN last_error
			          WHEN last_error LIKE 'external_ca_%'
			           AND last_error <> 'external_ca_idempotency_failed'
			           AND $4 = 'external_ca_idempotency_failed'
			          THEN last_error
			          ELSE $4
			        END,
			        last_error_facts = $10::jsonb,
			        refusals = refusals + CASE WHEN $11 = '' THEN 0 ELSE 1 END,
			        refusal_reason = CASE WHEN $11 = '' THEN refusal_reason ELSE $11 END,
			        next_attempt_at = $5,
			        status = $6,
			        worker_id = NULL,
			        lease_until = NULL
			  WHERE id = $1
			    AND tenant_id = $2
			    AND status = 'processing'
			    AND worker_id = $3`,
			[]any{claim.id, claim.msg.TenantID, o.workerID, persistedDeliveryError(deliverErr), next, status, deferred || receiverWait, enrollmentdiag.ExternalSigningClasses(), waits || forTarget,
				failureFactsJSON(deliverErr), refusalOf(deliverErr), managedkeystate.AllocationUnconfirmed},
			func(tag pgconn.CommandTag, err error, _ store.TxStatements) error {
				if err != nil {
					return fmt.Errorf("orchestrator: record failure: %w", err)
				}
				if tag.RowsAffected() != 1 {
					return fmt.Errorf("orchestrator: finalize outbox failure: lease for row %d was lost", claim.id)
				}
				return nil
			})
		if err != nil {
			return err
		}
		var existingClaim existingAtMostOnceClaimError
		if errors.As(deliverErr, &existingClaim) {
			// The old effect remains unknown and this attempt still consumes its
			// retry budget. It made no new receiver call, so release any probe
			// reservation without recording either success or another failure.
			// dispatchClaim releases only the reservation this attempt owns.
		} else if answered, marked := commandFailureOf(deliverErr); marked {
			// The failure is this command's own. A reply shows the receiver
			// works, which ends a probe; no reply says nothing either way.
			if answered {
				o.recordCircuitSuccess(claim.msg, now)
			}
		} else if !forTarget && !deferred && !IsDefiniteNoEffect(deliverErr) && (waits || !o.callBoundedDestinations[claim.msg.Destination]) {
			// A definite no-effect failure returned before any receiver I/O
			// (a local refusal, a missing configuration, a policy gate), so it
			// says nothing about the receiver's health; counting it would let
			// one refused message open the circuit for every other message of
			// the tenant's destination. Its own retry budget still bounds it.
			//
			// Work that ends inside this installation has no receiver at all. What fails
			// there is this one command, so the next one is not kept waiting for it: three
			// renewals that ran out of time on a busy host held up every other renewal of the
			// tenant for half a minute, over and over, until certificates expired.
			o.recordCircuitFailure(claim.msg, deliverErr, now)
		}
		return nil
	}

	// The delivery and the release of its hold are one fact, so one statement.
	tag, err := o.store.ExecSystem(ctx,
		`UPDATE outbox
		    SET status = 'delivered',
		        delivered_at = now(),
		        last_error = NULL,
		        refusal_reason = '',
		        worker_id = NULL,
		        lease_until = NULL,
		        receiver_pending_ids = array_remove(receiver_pending_ids, nullif($4, '')::uuid)
		  WHERE id = $1
		    AND tenant_id = $2
		    AND status = 'processing'
		    AND worker_id = $3`,
		claim.id, claim.msg.TenantID, o.workerID, attemptID)
	if err != nil {
		err = fmt.Errorf("orchestrator: record delivery: %w", err)
	} else if tag.RowsAffected() != 1 {
		err = fmt.Errorf("orchestrator: finalize outbox delivery: lease for row %d was lost", claim.id)
	}
	if err != nil {
		if attemptID != "" {
			// The receiver answered, whatever became of the row.
			err = errors.Join(err, o.completeRemoteDelivery(ctx, claim, attemptID))
		}
		return err
	}
	o.recordCircuitSuccess(claim.msg, o.clockNow())
	return nil
}

// ErrOutboxLeaseHeld reports that a completion was refused because a dispatch
// worker currently holds the row's lease. The leaseholder owns finalization, so
// the durable intent is not lost — but the caller must not report success, or it
// would retire an item whose effect another worker is still performing.
var ErrOutboxLeaseHeld = errors.New("orchestrator: outbox entry is leased by a dispatch worker")

// CompleteAgentJobClaim retires an agent-held external effect in the same
// PostgreSQL commit that closes its exact claim generation. Splitting those
// writes creates an impossible row: pending (so it can be executed again) but
// claim-completed (so no later attempt can ever finish it).
//
// The structured result is projected before this call. If this transaction is
// refused or interrupted, the claim remains open and the agent may retry; the
// result projector must therefore derive stable identities from the job's
// idempotency key.
func (o *Outbox) CompleteAgentJobClaim(ctx context.Context, tenantID, agentID string,
	jobID int64, attempt int, at time.Time) (completed bool, err error) {
	if tenantID == "" || agentID == "" || jobID <= 0 || attempt <= 0 {
		return false, errors.New("orchestrator: complete agent job requires tenant, agent, job and attempt")
	}
	msg := Message{ID: jobID, TenantID: tenantID}
	err = o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx,
			`UPDATE outbox
			    SET claim_completed_at = $5,
			        status = 'delivered',
			        delivered_at = $5,
			        last_error = NULL,
			        worker_id = NULL,
			        lease_until = NULL
			  WHERE tenant_id = $1
			    AND id = $3
			    AND claimed_by_agent_id = $2::uuid
			    AND claim_attempts = $4
			    AND claim_expires_at >= $5
			    AND claim_completed_at IS NULL
			    AND status = 'pending'
			    AND delivered_at IS NULL
			RETURNING destination, idempotency_key,
			          COALESCE(NULLIF(effect_lane, ''), destination)`,
			tenantID, agentID, jobID, attempt, at.UTC()).
			Scan(&msg.Destination, &msg.IdempotencyKey, &msg.EffectLane)
		if errors.Is(scanErr, pgx.ErrNoRows) {
			return nil
		}
		if scanErr != nil {
			return scanErr
		}
		completed = true
		return nil
	})
	if err != nil || !completed {
		return completed, err
	}
	o.recordCircuitSuccess(msg, at.UTC())
	return true, nil
}

// CompleteByKey marks the tenant's (destination, idempotencyKey) entry delivered on
// behalf of an in-request drainer that performed the external call itself or a
// source-receipt reconciler retiring an already observed external effect. It is
// the general non-claim completion outside finalizeClaim; CompleteAgentJobClaim
// is the narrower signed agent-result path.
// CompleteByKey carries the same two invariants:
//
//   - The lease predicate. finalizeClaim completes only a row this worker leased
//     ("status = 'processing' AND worker_id = $3"), which is what stops two workers
//     from completing the same item. A caller that never claimed the row holds no
//     lease, so the equivalent guarantee here is the inverse: refuse any row a
//     dispatch worker is currently holding and report ErrOutboxLeaseHeld. An expired
//     lease is fair game — claimOne's own recovery sweep already treats
//     "lease_until <= now" as reclaimable.
//   - The circuit breaker. finalizeClaim's success branch calls recordCircuitSuccess
//     so a destination that just answered stops being treated as failing. A
//     completion that skips it leaves the lane's circuit open and keeps the
//     dispatcher backing off a healthy endpoint.
//
// completed reports whether this call flipped the row; false with a nil error means
// the entry was already delivered or is no longer present. ErrOutboxLeaseHeld is
// never mapped to success: a caller that swallows it reports an item retired while
// the leaseholder is still performing its effect.
func (o *Outbox) CompleteByKey(ctx context.Context, tenantID, destination, idempotencyKey string) (completed bool, err error) {
	if tenantID == "" || destination == "" || idempotencyKey == "" {
		return false, errors.New("orchestrator: complete outbox entry requires tenant, destination and idempotency key")
	}
	now := o.clockNow()
	msg := Message{TenantID: tenantID, Destination: destination, IdempotencyKey: idempotencyKey}
	leaseHeld := false
	err = o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		scanErr := tx.QueryRow(ctx,
			`UPDATE outbox
			    SET status = 'delivered',
			        delivered_at = now(),
			        last_error = NULL,
			        worker_id = NULL,
			        lease_until = NULL
			  WHERE tenant_id = $1
			    AND destination = $2
			    AND idempotency_key = $3
			    AND status <> 'delivered'
			    AND (status <> 'processing' OR lease_until IS NULL OR lease_until <= $4)
			RETURNING id, COALESCE(NULLIF(effect_lane, ''), destination)`,
			tenantID, destination, idempotencyKey, now).
			Scan(&msg.ID, &msg.EffectLane)
		if !errors.Is(scanErr, pgx.ErrNoRows) {
			return scanErr
		}
		// Nothing flipped: either the entry is already delivered/absent, or a dispatch
		// worker holds a live lease on it. Tell those apart so a lease collision is
		// reported instead of silently reading like a replay.
		return tx.QueryRow(ctx,
			`SELECT count(*) > 0
			   FROM outbox
			  WHERE tenant_id = $1
			    AND destination = $2
			    AND idempotency_key = $3
			    AND status = 'processing'
			    AND lease_until > $4`,
			tenantID, destination, idempotencyKey, now).Scan(&leaseHeld)
	})
	if err != nil {
		return false, err
	}
	if leaseHeld {
		return false, ErrOutboxLeaseHeld
	}
	if msg.ID == 0 {
		return false, nil
	}
	o.recordCircuitSuccess(msg, now)
	return true, nil
}

// ReconcileObservedReceipts retires source-verified effects that projection
// replay found behind a recreated, unclaimed outbox intent. Projection changes
// pending to receipt_observed in the same transaction as the signed result, so
// neither the dispatcher nor an agent can perform the effect a second time.
// The orchestrator alone turns that staged row into delivered and records the
// destination's circuit success. A bounded page keeps this worker independent
// from the external-call pools and makes a long restore drain incrementally.
func (o *Outbox) ReconcileObservedReceipts(ctx context.Context) (int, error) {
	const pageSize = 64
	rows, err := o.store.SystemPool().Query(ctx,
		//trstctl:system-query — cross-tenant source-receipt reconciliation scans only exact staged outbox identities (tenant_id, destination, idempotency_key); each completion re-enters the tenant's RLS context without reading payload bytes.
		`SELECT tenant_id::text, destination, idempotency_key
		   FROM outbox
		  WHERE status = 'receipt_observed'
		    AND claimed_by_agent_id IS NULL
		    AND delivered_at IS NULL
		  ORDER BY id LIMIT $1`, pageSize)
	if err != nil {
		return 0, fmt.Errorf("orchestrator: list observed outbox receipts: %w", err)
	}
	type identity struct{ tenantID, destination, key string }
	var batch []identity
	for rows.Next() {
		var item identity
		if err := rows.Scan(&item.tenantID, &item.destination, &item.key); err != nil {
			rows.Close()
			return 0, err
		}
		batch = append(batch, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	completed := 0
	for _, item := range batch {
		changed, err := o.CompleteByKey(ctx, item.tenantID, item.destination, item.key)
		if err != nil {
			return completed, fmt.Errorf("orchestrator: complete observed outbox receipt: %w", err)
		}
		if changed {
			completed++
		}
	}
	return completed, nil
}

// persistedDeliveryError is deliberately closed-set. An external system may echo
// the credential/private key just sent to it in an error response; persisting
// arbitrary err.Error() would turn that attacker-controlled body into an
// unwipeable Go string and durable PostgreSQL secret leak (AN-8).
func safePersistableDeliveryClass(err error) (string, bool) {
	// Classify only the typed local constraint, never attacker-controlled prose.
	if trstcrypto.IsLeafValidityViolation(err) {
		return "certificate_profile_validity_refused", true
	}
	// B4-03: the refusal prose names the profile's rules, not a secret, but it
	// stays in the audit record of the profile decision; the job records the
	// fixed class.
	if errors.Is(err, ErrIssuanceProfileRefused) {
		return "certificate_profile_refused", true
	}
	if errors.Is(err, ErrNoRenewalCertificate) {
		return store.NoRenewalCertificateClass, true
	}
	if errors.Is(err, ErrBuiltInCANamesRefused) {
		return store.BuiltInCANamesRefusedClass, true
	}
	if errors.Is(err, ErrSignedBeforeRestore) {
		return store.SignedBeforeRestoreClass, true
	}
	// A subsystem may attach one of these closed, credential-free classes while
	// retaining its raw cause only in short-lived memory. Accept only this local
	// allowlist: an untrusted connector can implement the same method, but it
	// cannot choose arbitrary text that would become a durable secret leak.
	var classified interface{ SafeDeliveryClass() string }
	if errors.As(err, &classified) {
		class := classified.SafeDeliveryClass()
		if safe := enrollmentdiag.ExternalSigningClass(class); safe != "" {
			return safe, true
		}
		switch class {
		case "external_ca_account_failed", "external_ca_order_failed", "external_ca_finalize_failed", "external_ca_protocol_failed",
			"external_ca_provider_failed", "external_ca_record_failed", "external_ca_result_encode_failed",
			"external_ca_idempotency_failed", "external_ca_result_decode_failed", "external_ca_observation_failed",
			"external_ca_dns01_unconfigured", "external_delivery_timeout", "notification_receiver_not_configured", store.NotificationNoChannelExpired, "notification_test_destination_changed", "notification_destination_blocked", "notification_expiry_contact_changed", "notification_receipt_binding_conflict", store.ExpiryReopeningInactive, notify.ApprovalInactive, store.ClosedSiteNotification,
			ProviderLicenseWaitClass,
			"postgres_session_termination_denied",
			store.NotificationMailUnreachable, store.NotificationMailNameNotFound, store.NotificationMailTLSRefused,
			store.NotificationMailSignInRefused, store.NotificationMailRecipientRefused, store.NotificationMailRefused,
			store.NotificationChannelUnreachable, store.NotificationChannelNameNotFound, store.NotificationChannelTLSRefused,
			store.NotificationChannelSignInRefused, store.NotificationChannelRefused,
			store.StaticRotationClassUnreachable, store.StaticRotationClassUntrusted, store.StaticRotationClassRefusedSignIn, store.StaticRotationClassRefusedChange, store.StaticRotationClassAwaitingApproval,
			"report_removal_refused", "report_removal_kept", "report_removal_unconfirmed",
			"rekor_address_private", "rekor_connection_failed", "rekor_answer_refused", "rekor_receipt_not_matched":
			return class, true
		}
		if slices.Contains(auditsink.FailureReasons(), class) {
			return class, true
		}
	}
	return "", false
}

// tenantAdmissionRefusalClass names, from a closed set, why a delivery could
// not enter its tenant's service fence. The raw error is never logged.
func tenantAdmissionRefusalClass(err error) string {
	switch {
	case errors.Is(err, store.ErrTenantServiceBusy):
		return "tenant_service_busy"
	case errors.Is(err, store.ErrDatastoreBusy):
		return "datastore_busy"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "refused"
	}
}

func persistedDeliveryError(err error) string {
	if IsDeliveryDeferred(err) && errors.Is(err, managedkeystate.ErrAllocationUnconfirmed) {
		return managedkeystate.AllocationUnconfirmed
	}
	if class := ownOutageClass(err); class != "" {
		return class
	}
	if _, waits := targetWaitOf(err); waits {
		return TargetWaitClass
	}
	if class, ok := safePersistableDeliveryClass(err); ok {
		return class
	}
	switch {
	case IsDeliveryDeferred(err):
		return "delivery_deferred"
	case errors.Is(err, context.DeadlineExceeded):
		return "external_delivery_timeout"
	case errors.Is(err, context.Canceled):
		return "external_delivery_canceled"
	default:
		return "external_delivery_failed"
	}
}

func destroyDeliveryError(err error) {
	if err == nil {
		return
	}
	var destroyer interface{ Destroy() }
	if errors.As(err, &destroyer) {
		destroyer.Destroy()
	}
}

func (o *Outbox) retryDelay(attempts int) time.Duration {
	base := o.backoff(attempts)
	if base <= 0 {
		return 0
	}
	delay := o.jitter(base)
	if delay < 0 {
		return 0
	}
	if delay > base {
		return base
	}
	return delay
}

func (o *Outbox) reserveHalfOpenProbes(now time.Time, scope DestinationScope) ([]string, map[circuitKey]*circuitProbe) {
	if o.circuitFailureThreshold <= 0 {
		return []string{}, nil
	}
	var transitions []CircuitTransition

	o.circuitMu.Lock()
	o.pruneIdleCircuitsLocked(now)
	blocked := make([]string, 0, len(o.circuits))
	reserved := make(map[circuitKey]*circuitProbe)
	for key, circuit := range o.circuits {
		if !scope.matches(key.destination) {
			continue
		}
		switch circuit.state {
		case CircuitOpen:
			if now.Before(circuit.openUntil) {
				blocked = append(blocked, key.string())
				continue
			}
			from := circuit.state
			circuit.state = CircuitHalfOpen
			circuit.updatedAt = now
			circuit.probe = &circuitProbe{key: key}
			reserved[key] = circuit.probe
			if !circuit.quietProbe {
				transitions = append(transitions, CircuitTransition{
					TenantID: key.tenantID, Destination: circuit.family, Lane: key.destination,
					From: from, To: circuit.state, Failures: circuit.failures, OpenUntil: circuit.openUntil,
				})
			}
		case CircuitHalfOpen:
			blocked = append(blocked, key.string())
		}
	}
	o.circuitMu.Unlock()

	o.emitCircuitTransitions(transitions)
	return blocked, reserved
}

// releaseUnclaimedHalfOpenProbes returns reserved probes to Open. backoff is
// zero when a claimed probe ended without effect (the lane may be probed again
// at once) and circuitUnclaimedProbeBackoff when no row took the probe, so an
// idle lane is not flipped to half-open on every claim (C0438).
func (o *Outbox) releaseUnclaimedHalfOpenProbes(reserved map[circuitKey]*circuitProbe, claimed circuitKey, now time.Time, backoff time.Duration) {
	if len(reserved) == 0 {
		return
	}
	o.circuitMu.Lock()
	for key, probe := range reserved {
		if key == claimed {
			continue
		}
		if circuit := o.circuits[key]; circuit != nil && circuit.state == CircuitHalfOpen && circuit.probe == probe {
			circuit.state = CircuitOpen
			circuit.probe = nil
			circuit.openUntil = now.Add(backoff)
			circuit.updatedAt = now
			circuit.quietProbe = true
		}
	}
	o.circuitMu.Unlock()
}

func (o *Outbox) recordCircuitFailure(m Message, err error, now time.Time) {
	if o.circuitFailureThreshold <= 0 {
		return
	}
	key := circuitKey{tenantID: m.TenantID, destination: effectiveOutboxLane(m.Destination, m.EffectLane)}
	var transition *CircuitTransition

	o.circuitMu.Lock()
	circuit := o.circuits[key]
	if circuit == nil {
		circuit = &outboxCircuit{state: CircuitClosed, family: m.Destination}
		o.circuits[key] = circuit
	} else if circuit.family != m.Destination {
		circuit.family = "mixed"
	}
	from := circuit.state
	circuit.failures++
	circuit.lastError = persistedDeliveryError(err)
	circuit.updatedAt = now
	circuit.failedAt = now
	// A lane that waits for a system of this installation asks again every few seconds.
	// Only its first opening is reported, not each of these probes.
	waits := isOwnOutage(err)
	reported := waits && circuit.quietProbe
	circuit.quietProbe = waits
	if circuit.state == CircuitHalfOpen || circuit.failures >= o.circuitFailureThreshold {
		circuit.probe = nil
		circuit.state = CircuitOpen
		openFor := o.circuitOpenDuration
		if waits {
			openFor = min(openFor, ownOutageRecheck)
		}
		circuit.openUntil = now.Add(openFor)
	}
	if from != circuit.state && !reported {
		transition = &CircuitTransition{
			TenantID: key.tenantID, Destination: circuit.family, Lane: key.destination,
			From: from, To: circuit.state, Failures: circuit.failures, OpenUntil: circuit.openUntil,
		}
	}
	o.circuitMu.Unlock()

	if transition != nil {
		o.emitCircuitTransitions([]CircuitTransition{*transition})
	}
}

func (o *Outbox) recordCircuitSuccess(m Message, now time.Time) {
	if o.circuitFailureThreshold <= 0 {
		return
	}
	key := circuitKey{tenantID: m.TenantID, destination: effectiveOutboxLane(m.Destination, m.EffectLane)}
	var transition *CircuitTransition

	o.circuitMu.Lock()
	circuit := o.circuits[key]
	if circuit != nil {
		if circuit.family != m.Destination {
			circuit.family = "mixed"
		}
		from := circuit.state
		circuit.state = CircuitClosed
		circuit.probe = nil
		circuit.failures = 0
		circuit.openUntil = time.Time{}
		circuit.updatedAt = now
		circuit.quietProbe = false
		circuit.lastError = ""
		if from != circuit.state {
			transition = &CircuitTransition{
				TenantID: key.tenantID, Destination: circuit.family, Lane: key.destination,
				From: from, To: circuit.state, Failures: circuit.failures,
			}
		}
	}
	o.circuitMu.Unlock()

	if transition != nil {
		o.emitCircuitTransitions([]CircuitTransition{*transition})
	}
}

func (o *Outbox) emitCircuitTransitions(transitions []CircuitTransition) {
	if o.circuitObserver == nil {
		return
	}
	for _, tr := range transitions {
		o.circuitObserver(tr)
	}
}

// CircuitRetryDelay returns the remaining cooldown of one tenant's effect
// lane. A parent that needs this lane can delay its own retry without
// reserving a probe or affecting the retry budget of the failed child.
func (o *Outbox) CircuitRetryDelay(tenantID, lane string) time.Duration {
	o.circuitMu.Lock()
	defer o.circuitMu.Unlock()
	circuit := o.circuits[circuitKey{tenantID: tenantID, destination: lane}]
	if circuit == nil || circuit.state != CircuitOpen {
		return 0
	}
	return max(0, circuit.openUntil.Sub(o.clockNow()))
}

// CircuitStates returns a deterministic snapshot of the worker's per-tenant,
// per-destination circuit states for operator-facing status surfaces.
func (o *Outbox) CircuitStates() []CircuitSnapshot {
	o.circuitMu.Lock()
	defer o.circuitMu.Unlock()
	out := make([]CircuitSnapshot, 0, len(o.circuits))
	for key, circuit := range o.circuits {
		out = append(out, CircuitSnapshot{
			TenantID: key.tenantID, Destination: key.destination,
			State: circuit.state, Failures: circuit.failures, OpenUntil: circuit.openUntil,
			UpdatedAt: circuit.updatedAt, LastError: circuit.lastError,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].Destination < out[j].Destination
	})
	return out
}

// Pending returns the tenant's not-yet-delivered entries (pending, processing,
// or failed), newest bookkeeping included, for observability. It is tenant-scoped
// under RLS. Cancelled rows remain readable by ID and in delivery history.
func (o *Outbox) Pending(ctx context.Context, tenantID string) ([]Record, error) {
	var out []Record
	now := o.clockNow()
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx,
			`SELECT id, tenant_id::text, destination, payload, idempotency_key, status, attempts, COALESCE(last_error, ''),
			        (status = 'processing' AND lease_until IS NOT NULL AND lease_until > $2) AS lease_held
			   FROM outbox
			  WHERE tenant_id = $1 AND status NOT IN ('delivered', 'cancelled')
			  ORDER BY id`, tenantID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Record
			if err := rows.Scan(&r.ID, &r.TenantID, &r.Destination, &r.Payload,
				&r.IdempotencyKey, &r.Status, &r.Attempts, &r.LastError, &r.LeaseHeld); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// Get returns one outbox entry in its tenant context (RLS-enforced), exposing its
// retry state.
func (o *Outbox) Get(ctx context.Context, tenantID string, id int64) (Record, error) {
	var r Record
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`SELECT id, tenant_id::text, destination, payload, idempotency_key, status, attempts, COALESCE(last_error, '')
			   FROM outbox
			  WHERE tenant_id = $1 AND id = $2`, tenantID, id).
			Scan(&r.ID, &r.TenantID, &r.Destination, &r.Payload,
				&r.IdempotencyKey, &r.Status, &r.Attempts, &r.LastError)
	})
	return r, err
}

// circuitIdleRetention is how long a CLOSED circuit is kept after its last
// update before it is forgotten.
const circuitIdleRetention = time.Hour

// circuitUnclaimedProbeBackoff is how long a lane whose reserved probe was not
// claimed stays open before it can be reserved again.
const circuitUnclaimedProbeBackoff = time.Second

// circuitFailureRetention is how long a circuit that holds failures, and has
// seen none since, is kept before it is forgotten.
const circuitFailureRetention = 24 * time.Hour

// maxCircuitsPerTenant bounds the circuits one tenant can hold; past it the
// oldest closed ones that still carry failures are forgotten (C0438).
const maxCircuitsPerTenant = 1024

// pruneIdleCircuitsLocked drops closed circuits that have been idle.
//
// The map is keyed by (tenant, destination) and nothing ever deleted from it, so
// it grew with every tenant-destination pair the deployment ever used and was
// then iterated IN FULL on every claim — the sweep got slower the longer the
// process ran. Forgetting a closed circuit is information-free: the claim path
// creates one on demand, and a missing key already means "closed". Open and
// half-open circuits are never pruned, because those DO carry state.
//
// Callers hold o.circuitMu.
func (o *Outbox) pruneIdleCircuitsLocked(now time.Time) {
	for key, circuit := range o.circuits {
		if circuit == nil {
			delete(o.circuits, key)
			continue
		}
		if circuit.state != CircuitHalfOpen && circuit.probe == nil && circuit.failures != 0 {
			// A lane that failed and never succeeded again (its rows
			// dead-lettered, its channel deleted) would otherwise stay in the
			// map, be scanned on every claim and flap Open/HalfOpen forever.
			// A missing key already means closed (C0438).
			last := circuit.failedAt
			if last.IsZero() {
				last = circuit.updatedAt
			}
			if !last.IsZero() && now.Sub(last) >= circuitFailureRetention && !now.Before(circuit.openUntil) {
				delete(o.circuits, key)
			}
			continue
		}
		if circuit.state != CircuitClosed || circuit.failures != 0 {
			continue
		}
		if !circuit.updatedAt.IsZero() && now.Sub(circuit.updatedAt) >= circuitIdleRetention {
			delete(o.circuits, key)
		}
	}
	o.capTenantCircuitsLocked()
}

// capTenantCircuitsLocked forgets a tenant's oldest closed circuits that hold
// failures while it is over maxCircuitsPerTenant. Open and half-open circuits
// carry live state and are kept. Callers hold o.circuitMu.
func (o *Outbox) capTenantCircuitsLocked() {
	if len(o.circuits) <= maxCircuitsPerTenant {
		return
	}
	byTenant := map[string][]circuitKey{}
	for key := range o.circuits {
		byTenant[key.tenantID] = append(byTenant[key.tenantID], key)
	}
	for _, keys := range byTenant {
		over := len(keys) - maxCircuitsPerTenant
		if over <= 0 {
			continue
		}
		var evictable []circuitKey
		for _, key := range keys {
			if c := o.circuits[key]; c.state == CircuitClosed && c.probe == nil {
				evictable = append(evictable, key)
			}
		}
		sort.Slice(evictable, func(i, j int) bool {
			return o.circuits[evictable[i]].failedAt.Before(o.circuits[evictable[j]].failedAt)
		})
		for i := 0; i < over && i < len(evictable); i++ {
			delete(o.circuits, evictable[i])
		}
	}
}

// failureFactsJSON is the list of channels that failed, each with the host and port it is set to
// use and the receiver's short code. It is nil, and so NULL, when the error names no channel.
func failureFactsJSON(err error) []byte {
	all := notify.AllChannelFailureFacts(err)
	var answered *deliveryAnswer
	if len(all) == 0 && errors.As(err, &answered) {
		raw, _ := json.Marshal([]map[string]string{{"channel": "receiver", "detail": answered.text}})
		return raw
	}
	if len(all) == 0 {
		return nil
	}
	type fact struct {
		Channel string `json:"channel"`
		Class   string `json:"class,omitempty"`
		Target  string `json:"target,omitempty"`
		Detail  string `json:"detail,omitempty"`
	}
	out := make([]fact, 0, len(all))
	for _, f := range all {
		out = append(out, fact{Channel: f.Channel, Class: f.Class, Target: f.Target, Detail: f.Detail})
	}
	raw, _ := json.Marshal(out)
	return raw
}

// ReceiverAnswer is the sentence that WithAnswer kept in a row's failure facts.
func ReceiverAnswer(facts []byte) string {
	var kept []struct {
		Channel string `json:"channel"`
		Detail  string `json:"detail"`
	}
	if json.Unmarshal(facts, &kept) != nil || len(kept) != 1 || kept[0].Channel != "receiver" {
		return ""
	}
	return kept[0].Detail
}
