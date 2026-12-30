// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/dependents"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// IssuanceService issues certificates through a CA on the platform's safety
// rails: idempotency (AN-5) so a retried request never mints two certificates,
// and an outbox record (AN-6) so every issuance is observable. It is the path
// the orchestrator drives and the seam the upstream CA plugins (e.g. Let's
// Encrypt) plug into behind the same CA interface.
type IssuanceService struct {
	ca     CA
	idem   *orchestrator.Idempotency
	outbox *orchestrator.Outbox
	store  *store.Store
	log    *events.Log // optional; when set, profile-gated decisions are audited (S8.1)

	outboxAuthorityID string
	wakeOutbox        func()
	dependentRecorder dependents.Recorder
	refused           RefusedCertificateHandler
	externalReplay    ExternalIssueReplaySafety
	// signingMarkedByIssuer says that the CA calls BeginSigning itself.
	signingMarkedByIssuer bool
	issuerLifetime        *issuerLifetime

	// lifetimeLogger and lifetimeWarnBelow surface a certificate whose whole
	// remaining lifetime is shorter than the tenant's expiry alert window. An
	// external authority chooses the lifetime (trstctl cannot request an ACME
	// profile yet), and a six-day certificate against a fourteen-day window
	// raises an expiry alert within a minute of issuance. The WARN names the
	// tenant and authority so the operator can read the alert as "the CA's
	// lifetime policy", not "renewal is broken".
	lifetimeLogger    *slog.Logger
	lifetimeWarnBelow time.Duration

	// waitMu guards waiting, the count of result polls each tenant has open.
	waitMu  sync.Mutex
	waiting map[string]int
}

// ExternalIssueReplaySafety is the audited upstream crash contract. The default
// is at-most-once: a provider without a pre-submit token must never be called
// blindly after an ambiguous failure. Reconciled is reserved for adapters that
// enforce the supplied ProviderIdempotencyKey at their receiver.
type ExternalIssueReplaySafety uint8

const (
	ExternalIssueAtMostOnce ExternalIssueReplaySafety = iota
	ExternalIssueReconciled
)

// Option configures an IssuanceService.
type Option func(*IssuanceService)

// WithAuditLog wires the event log so profile-gated issuance decisions are emitted
// as AN-2 audit events (with the actor from the request context).
func WithAuditLog(log *events.Log) Option { return func(s *IssuanceService) { s.log = log } }

// WithLifetimeWarning logs a WARN when an issued certificate's remaining
// lifetime is below the given window (the tenant's expiry alert window). A nil
// logger or a non-positive window disables the check.
func WithLifetimeWarning(logger *slog.Logger, below time.Duration) Option {
	return func(s *IssuanceService) { s.lifetimeLogger, s.lifetimeWarnBelow = logger, below }
}

// WithOutboxIssueWorker moves provider issuance to the shared outbox dispatcher.
// authorityID identifies which configured CA owns the external-ca.issue row, and
// wake asks that normal bounded worker to sweep after the durable intent commits.
// It never performs provider work on the request goroutine.
func WithOutboxIssueWorker(authorityID string, wake func()) Option {
	return func(s *IssuanceService) {
		s.outboxAuthorityID = authorityID
		s.wakeOutbox = wake
	}
}

// WithSigningMarkedByIssuer is for a CA that calls BeginSigning before the
// request that can create a certificate. Without it every request to the CA
// counts as that step.
func WithSigningMarkedByIssuer() Option {
	return func(s *IssuanceService) { s.signingMarkedByIssuer = true }
}

// WithExternalIssueReplaySafety attaches the provider adapter's audited replay
// contract. Unknown values fail closed to at-most-once.
func WithExternalIssueReplaySafety(safety ExternalIssueReplaySafety) Option {
	return func(s *IssuanceService) {
		if safety == ExternalIssueReconciled {
			s.externalReplay = safety
		}
	}
}

// WithDependentRecorder registers a feature-neutral observer for credentials
// minted by this issuance path. Edition code can attach an implementation through
// the tagged attach seam without making core import the edition package.
func WithDependentRecorder(rec dependents.Recorder) Option {
	return func(s *IssuanceService) { s.dependentRecorder = rec }
}

// RefusedCertificateHandler is told of a certificate that the CA issued and the
// rule refuses: the operation it was made for, and what the CA sent and the rule
// wants in one sentence. The certificate is valid at the CA until revoked.
type RefusedCertificateHandler func(ctx context.Context, operationKey string, req IssueRequest, cert Certificate, sentence string) error

// WithRefusedCertificateHandler attaches that handler.
func WithRefusedCertificateHandler(handler RefusedCertificateHandler) Option {
	return func(s *IssuanceService) { s.refused = handler }
}

// NewIssuanceService wires an issuance service over a CA and the platform's
// idempotency and outbox.
func NewIssuanceService(ca CA, idem *orchestrator.Idempotency, outbox *orchestrator.Outbox, st *store.Store, opts ...Option) *IssuanceService {
	s := &IssuanceService{ca: ca, idem: idem, outbox: outbox, store: st}
	for _, o := range opts {
		o(s)
	}
	return s
}

const DestinationExternalCAIssue = "external-ca.issue"

// ErrExternalIssueIncomplete means an external-CA outbox worker did not complete
// the idempotent result before the served request needed to return.
var ErrExternalIssueIncomplete = errors.New("ca: external CA issue result is not complete")

// ErrExternalIssuePending means the bounded result wait ended while the durable
// request can still finish. A caller may poll with the exact same CSR and key;
// this does not authorize a new request or bypass the current job claim.
var ErrExternalIssuePending = errors.New("ca: external CA issuance is still pending")

const (
	externalIssueResultPollInterval = 10 * time.Millisecond
	// externalIssueResultPollMax caps the backoff between polls (N0120): a
	// waiter that has not seen its result after a few polls is waiting on a
	// slow CA or a backlogged dispatcher, and keeps asking more slowly.
	externalIssueResultPollMax     = time.Second
	externalIssueResultWaitTimeout = 30 * time.Second
)

// maxExternalIssueWaitersPerTenant bounds the result polls one tenant may hold
// open at once (N0120). A poll holds a goroutine and a database round trip
// every second for up to the wait timeout, so a burst of slow external issues
// must not grow that without limit. A request over the cap is already enqueued;
// it returns ErrExternalIssuePending and its caller polls again with the same
// CSR and key.
const maxExternalIssueWaitersPerTenant = 16

// acquireExternalIssueWait reserves one of the tenant's wait slots.
func (s *IssuanceService) acquireExternalIssueWait(tenantID string) (release func(), ok bool) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if s.waiting == nil {
		s.waiting = make(map[string]int)
	}
	if s.waiting[tenantID] >= maxExternalIssueWaitersPerTenant {
		return nil, false
	}
	s.waiting[tenantID]++
	return func() {
		s.waitMu.Lock()
		defer s.waitMu.Unlock()
		if s.waiting[tenantID]--; s.waiting[tenantID] <= 0 {
			delete(s.waiting, tenantID)
		}
	}, true
}

// nextExternalIssuePoll doubles the poll delay up to the cap.
func nextExternalIssuePoll(d time.Duration) time.Duration {
	if d *= 2; d > externalIssueResultPollMax {
		return externalIssueResultPollMax
	}
	return d
}

// ExternalProfileRevision pins the tenant profile version and its canonical specification digest.
type ExternalProfileRevision struct {
	Version int    `json:"version"`
	Digest  string `json:"digest"`
}

var ErrExternalProfileRefused = errors.New("ca: certificate profile refused issuance")

// ExternalIssuePayload is the durable outbox payload for provider-backed CA
// issuance. It carries the full provider request so the outbox worker, not the
// request handler, owns issue/poll/download side effects.
type ExternalIssuePayload struct {
	ProfileRevision *ExternalProfileRevision `json:"profile_revision,omitempty"`
	AuthorityID     string                   `json:"authority_id"`
	TenantID        string                   `json:"tenant_id"`
	CSR             []byte                   `json:"csr_der"`
	DNSNames        []string                 `json:"dns_names,omitempty"`
	TTLNanos        int64                    `json:"ttl_nanos"`
	// A provider TTL accounts for issuer backdating. Keep the reviewed request
	// intact for conflict detection, including commands queued before this field.
	ProviderTTLNanos       int64    `json:"provider_ttl_nanos,omitempty"`
	ProviderIdempotencyKey string   `json:"provider_idempotency_key"`
	ProfileName            string   `json:"profile_name,omitempty"`
	Protocol               string   `json:"protocol,omitempty"`
	RequestedEKUs          []string `json:"requested_ekus,omitempty"`
	RequestBinding         string   `json:"request_binding"`
	// KeyOrigin travels with the queued intent so a crash-recovered issue
	// records the custody its caller stated (A121); older intents carry none.
	KeyOrigin string `json:"key_origin,omitempty"`
	// OwnerID is the owner that the request named or took over from the certificate it replaces,
	// settled when the request was accepted so that a delivery after a restart records the same one.
	OwnerID    string `json:"owner_id,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
}

func externalIssueResultKey(idempotencyKey string) string {
	return "external-ca.issue:" + idempotencyKey
}

// IssueRecordIdempotencyKey returns the outbox key for the ca.issue
// observability row that follows an upstream CA issue. The provider call itself
// uses idempotencyKey; this sibling key prevents the external-ca.issue intent and
// ca.issue record from collapsing into one outbox row while still deduping crash
// recovery retries.
func IssueRecordIdempotencyKey(idempotencyKey string) string {
	return idempotencyKey + ":ca.issue"
}

func dependentRecordIdempotencyKey(idempotencyKey string) string {
	return idempotencyKey + ":ca.issue.dependent"
}

func newExternalIssuePayload(authorityID string, req IssueRequest) ExternalIssuePayload {
	return ExternalIssuePayload{
		ProfileRevision:        req.profileRevision,
		AuthorityID:            authorityID,
		TenantID:               req.TenantID,
		CSR:                    append([]byte(nil), req.CSR...),
		DNSNames:               append([]string(nil), req.DNSNames...),
		TTLNanos:               int64(req.TTL),
		ProviderIdempotencyKey: req.ProviderIdempotencyKey,
		ProfileName:            req.ProfileName,
		Protocol:               req.Protocol,
		RequestedEKUs:          append([]string(nil), req.RequestedEKUs...),
		RequestBinding:         req.RequestBinding,
		KeyOrigin:              req.KeyOrigin,
		OwnerID:                req.OwnerID,
		IdentityID:             req.IdentityID,
	}
}

func (p ExternalIssuePayload) IssueRequest() IssueRequest {
	ttl := time.Duration(p.TTLNanos)
	if p.ProviderTTLNanos > 0 {
		ttl = time.Duration(p.ProviderTTLNanos)
	}
	return IssueRequest{
		profileRevision:        p.ProfileRevision,
		TenantID:               p.TenantID,
		CSR:                    append([]byte(nil), p.CSR...),
		DNSNames:               append([]string(nil), p.DNSNames...),
		TTL:                    ttl,
		ProviderIdempotencyKey: p.ProviderIdempotencyKey,
		ProfileName:            p.ProfileName,
		Protocol:               p.Protocol,
		RequestedEKUs:          append([]string(nil), p.RequestedEKUs...),
		RequestBinding:         p.RequestBinding,
		KeyOrigin:              p.KeyOrigin,
		OwnerID:                p.OwnerID,
		IdentityID:             p.IdentityID,
	}
}

// EndpointIssueKey binds an endpoint signing operation to its accepted
// transition. Approval reads use the same key as the issuing worker.
func EndpointIssueKey(transitionKey string) string {
	return "endpoint-binding:" + transitionKey
}

// ExternalIssueKey scopes the durable signing operation to the selected CA.
func ExternalIssueKey(operationKey, authorityID string) string {
	return operationKey + ":external-ca:" + authorityID
}

// ExternalCertificateID is the id under which the certificate of one order is
// kept, known from the moment the order is made: an order that the CA fills
// later is read there.
func ExternalCertificateID(tenantID, orderKey string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(tenantID+"\x00external-ca\x00"+orderKey)).String()
}

// ProviderIdempotencyKey derives a provider-safe token from trstctl's
// Idempotency-Key. Hex keeps it accepted by conservative upstream APIs such as
// AWS PCA while preserving deterministic retry behavior.
func ProviderIdempotencyKey(idempotencyKey string) string {
	const tokenBytes = 32
	sum := crypto.SHA256Hex([]byte(idempotencyKey))
	if len(sum) <= tokenBytes {
		return sum
	}
	return sum[:tokenBytes]
}

// ErrIssuanceNotSubmitted is an adapter's positive proof that its certificate
// signing operation was not entered. It is not an HTTP status or generic timeout.
// Preparation may have performed receiver I/O; this is deliberately distinct from
// orchestrator.DefiniteNoEffect, which proves that no receiver I/O began.
var ErrIssuanceNotSubmitted = errors.New("ca: certificate signing was not submitted")

// issueTraced asks the CA for one certificate. When the attempt failed before
// any HTTP request byte left (the CA's name did not resolve, its connection was
// refused, TLS or the outbound policy stopped it), nothing was submitted, so the
// at-most-once claim is released and the job's next attempt asks again. Without
// that, one failed connection ended an unattended renewal.
func (s *IssuanceService) issueTraced(ctx context.Context, req IssueRequest) (Certificate, error) {
	traced, sent := netsec.TraceSend(ctx)
	cert, err := s.ca.Issue(traced, req)
	if sent.BeforeSend(err) && !errors.Is(err, ErrIssuanceNotSubmitted) {
		return Certificate{}, fmt.Errorf("%w: %w", ErrIssuanceNotSubmitted, err)
	}
	return cert, err
}

// ValidateRequestedDNSNames refuses a requested DNS name that an upstream CA
// adapter could read as more than one name or as something other than a name
// (N0122): adapters join the names with commas, so a name holding a comma, a
// space or a control character would be checked by the profile as one value and
// interpreted by the CA as several.
func ValidateRequestedDNSNames(names []string) error {
	for _, name := range names {
		if name == "" || len(name) > 253 {
			return fmt.Errorf("%w: a requested DNS name is empty or too long", ErrExternalProfileRefused)
		}
		for _, r := range name {
			if r <= ' ' || r == 0x7f || r == ',' || r == ';' {
				return fmt.Errorf("%w: a requested DNS name holds a separator or control character", ErrExternalProfileRefused)
			}
		}
	}
	return nil
}

// Issue signs the request under idempotencyKey: the first call mints the
// certificate and records the issuance in the outbox; a replay with the same key
// returns the original certificate without minting again.
func (s *IssuanceService) Issue(ctx context.Context, req IssueRequest, idempotencyKey string) (Certificate, error) {
	// A subject key that fails a structural weak-key check never reaches an
	// external CA connector (owner decision, batch 11).
	if len(req.CSR) > 0 {
		inspected, err := crypto.InspectOpaqueCSR(req.CSR)
		if err != nil {
			return Certificate{}, fmt.Errorf("ca: CSR does not parse: %w", err)
		}
		if err := crypto.RefuseWeakSubjectKey(inspected.RawSubjectPublicKeyInfo); err != nil {
			return Certificate{}, err
		}
	}
	if err := ValidateRequestedDNSNames(req.DNSNames); err != nil {
		return Certificate{}, err
	}
	if req.ProviderIdempotencyKey == "" {
		req.ProviderIdempotencyKey = ProviderIdempotencyKey(idempotencyKey)
	}
	if err := s.inheritReplacedOwner(ctx, &req); err != nil {
		return Certificate{}, err
	}
	if s.outboxAuthorityID != "" {
		return s.issueViaOutbox(ctx, req, idempotencyKey)
	}
	if err := s.admitProfile(ctx, &req); err != nil {
		return Certificate{}, err
	}
	if err := s.recordIntent(ctx, req.TenantID, idempotencyKey, req); err != nil {
		return Certificate{}, err
	}
	raw, err := s.idem.DoAtMostOnceEffect(ctx, req.TenantID, idempotencyKey, func(ctx context.Context) ([]byte, error) {
		cert, err := s.issueTraced(ctx, req)
		if err != nil {
			if errors.Is(err, ErrIssuanceNotSubmitted) {
				return nil, orchestrator.ConfirmedNoMutation(err)
			}
			return nil, err
		}
		s.observeLifetime(req.TenantID, cert)
		return json.Marshal(cert)
	})
	if err != nil {
		return Certificate{}, err
	}
	var cert Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		return Certificate{}, err
	}
	if err := s.validateIssuedCertificate(ctx, req, cert); err != nil {
		return Certificate{}, err
	}
	// Cache the returned provider result before local recording. A projection
	// failure can then replay this exact certificate without signing again.
	if err := s.record(ctx, req.TenantID, idempotencyKey, req.RequestBinding, req.KeyOrigin, req.Protocol, issuedOwner(req), cert); err != nil {
		return Certificate{}, err
	}
	if err := s.recordDependentOnce(ctx, req, idempotencyKey, cert); err != nil {
		return Certificate{}, err
	}
	return cert, nil
}

func (s *IssuanceService) issueViaOutbox(ctx context.Context, req IssueRequest, idempotencyKey string) (Certificate, error) {
	if req.RequestBinding == "" {
		return Certificate{}, errors.New("ca: external CA issue is missing its authenticated request binding")
	}
	if cert, found, err := s.recoverExternalIssue(ctx, req.TenantID, idempotencyKey, req.RequestBinding); err != nil || found {
		return cert, err
	}
	if req.ProfileName != "" {
		if cert, found, err := s.resumeProfiledIntent(ctx, req, idempotencyKey); found || err != nil {
			return cert, err
		}
		if err := s.admitProfile(ctx, &req); err != nil {
			return Certificate{}, err
		}
	}
	cmd, err := s.providerPayload(req)
	if err != nil {
		return Certificate{}, err
	}
	payload, err := json.Marshal(cmd)
	if err != nil {
		return Certificate{}, err
	}
	var (
		outboxID        int64
		initialAttempts int
	)
	if err := s.store.WithTenant(ctx, req.TenantID, func(tx pgx.Tx) error {
		if _, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID:       req.TenantID,
			Destination:    DestinationExternalCAIssue,
			IdempotencyKey: idempotencyKey,
			Payload:        payload,
			EffectLane:     DestinationExternalCAIssue + ":authority:" + s.outboxAuthorityID,
			NotBefore:      orchestrator.UrgentAt(req.NeededBy),
		}); err != nil {
			return err
		}
		return tx.QueryRow(ctx,
			`SELECT id, attempts
			   FROM outbox
			  WHERE tenant_id = $1 AND idempotency_key = $2`,
			req.TenantID, idempotencyKey).Scan(&outboxID, &initialAttempts)
	}); err != nil {
		// A concurrent admission can pin another revision between our lookup
		// and enqueue. Join it only if the complete original command matches.
		if req.ProfileName != "" && errors.Is(err, store.ErrIdempotencyConflict) {
			if cert, found, retryErr := s.resumeProfiledIntent(ctx, req, idempotencyKey); found || retryErr != nil {
				return cert, retryErr
			}
		}
		return Certificate{}, err
	}
	if s.wakeOutbox != nil {
		s.wakeOutbox()
	}
	return s.waitForExternalIssue(ctx, req.TenantID, idempotencyKey, req.RequestBinding, outboxID, initialAttempts)
}

func (s *IssuanceService) waitForExternalIssue(ctx context.Context, tenantID, idempotencyKey, requestBinding string, outboxID int64, initialAttempts int) (result Certificate, resultErr error) {
	release, ok := s.acquireExternalIssueWait(tenantID)
	if !ok {
		return Certificate{}, fmt.Errorf("%w: too many issue results are being awaited for this tenant; retry with the same request", ErrExternalIssuePending)
	}
	defer release()
	waitCtx, cancel := context.WithTimeout(ctx, externalIssueResultWaitTimeout)
	defer cancel()
	defer func() {
		// Only our result-wait deadline is pending. Preserve caller cancellation
		// and worker/provider failures as their own outcomes.
		if ctx.Err() == nil && errors.Is(waitCtx.Err(), context.DeadlineExceeded) && errors.Is(resultErr, context.DeadlineExceeded) {
			resultErr = ErrExternalIssuePending
		}
	}()
	delay := externalIssueResultPollInterval
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		if cert, found, err := s.recoverExternalIssue(waitCtx, tenantID, idempotencyKey, requestBinding); err != nil {
			return Certificate{}, err
		} else if found {
			return cert, nil
		}
		var raw []byte
		var err error
		if s.externalReplay == ExternalIssueReconciled {
			raw, err = s.idem.BoundResult(waitCtx, tenantID, externalIssueResultKey(idempotencyKey), requestBinding)
		} else {
			raw, err = s.idem.Result(waitCtx, tenantID, externalIssueResultKey(idempotencyKey))
		}
		var cert Certificate
		if err == nil {
			if err := json.Unmarshal(raw, &cert); err != nil {
				return Certificate{}, err
			}
		}
		if err != nil && !errors.Is(err, orchestrator.ErrIdempotencyNotFound) && !errors.Is(err, orchestrator.ErrInProgress) {
			return Certificate{}, err
		}
		record, recordErr := s.outbox.Get(waitCtx, tenantID, outboxID)
		if recordErr != nil {
			return Certificate{}, recordErr
		}
		// A cached provider response precedes local projection/notification.
		// Only a completed worker (or durable recovery above) makes it usable.
		if err == nil && record.Status == "delivered" {
			return cert, nil
		}
		// A retryable worker failure still belongs to this exact issuance.
		// Keep its request binding and provider idempotency key while the
		// dispatcher retries; only exhausted delivery is terminal.
		if record.Status == "failed" {
			return Certificate{}, observedIssueError(record.LastError, fmt.Errorf("%w: worker attempt failed", ErrExternalIssueIncomplete))
		}
		if record.Status == "pending" && record.Attempts > initialAttempts && record.LastError != "" {
			return Certificate{}, observedIssueError(record.LastError, ErrExternalIssuePending)
		}
		select {
		case <-waitCtx.Done():
			return Certificate{}, waitCtx.Err()
		case <-timer.C:
		}
		delay = nextExternalIssuePoll(delay)
		timer.Reset(delay)
	}
}

// DeliverExternalIssue performs one external-ca.issue outbox message. It is the
// only place the provider-backed CA is called when WithOutboxIssueWorker is set.

// observeLifetime is the WithLifetimeWarning check. It reads only public
// certificate facts (expiry) and routing metadata; no error text, no body.
func (s *IssuanceService) observeLifetime(tenantID string, cert Certificate) {
	if s.lifetimeLogger == nil || s.lifetimeWarnBelow <= 0 || cert.NotAfter.IsZero() {
		return
	}
	remaining := time.Until(cert.NotAfter)
	if remaining >= s.lifetimeWarnBelow {
		return
	}
	s.lifetimeLogger.Warn("external CA issued a certificate whose whole lifetime is inside the expiry alert window; expect an immediate expiry alert, or check the certificate rule and the lifetime that the CA allows",
		slog.String("tenant_id", tenantID), slog.String("authority_id", s.outboxAuthorityID),
		slog.Duration("remaining_lifetime", remaining.Round(time.Minute)), slog.Duration("alert_before", s.lifetimeWarnBelow),
		slog.String("finding", "DP2-032"))
}

func (s *IssuanceService) DeliverExternalIssue(ctx context.Context, m orchestrator.Message) error {
	if m.VaultRecoverySHA256 != "" {
		return errors.New("ca: a Vault readback cannot enter a signing path")
	}
	return s.deliverExternalIssue(ctx, m, nil, nil)
}

// VaultReadback may fetch an already signed leaf, never submit a CSR.
type VaultReadback func(context.Context, IssueRequest, string, string) (Certificate, error)

// DeliverVaultReadback shares the normal policy checks, certificate recording
// and dependent notifications. It cannot release or replace the original claim.
func (s *IssuanceService) DeliverVaultReadback(ctx context.Context, m orchestrator.Message, read VaultReadback) error {
	if read == nil || len(m.VaultRecoverySHA256) != 64 || s.externalReplay != ExternalIssueAtMostOnce {
		return errors.New("ca: missing Vault readback grant")
	}
	return s.deliverExternalIssue(ctx, m, read, nil)
}

// DeliverVaultSecondReadback can only inspect the outcome of a separately
// claimed attempt. Never treat an absent slot as a reason to submit a request.
func (s *IssuanceService) DeliverVaultSecondReadback(ctx context.Context, m orchestrator.Message, read VaultReadback) error {
	if read == nil {
		return errors.New("ca: no Vault retry readback")
	}
	second := VaultResubmissionKey(m.IdempotencyKey)
	return s.DeliverVaultReadback(ctx, m, func(ctx context.Context, req IssueRequest, binding, payloadHash string) (Certificate, error) {
		_, err := s.idem.Result(ctx, m.TenantID, second)
		if err != nil && !errors.Is(err, orchestrator.ErrInProgress) && !errors.Is(err, orchestrator.ErrEffectIndeterminate) {
			return Certificate{}, err
		}
		req.ProviderIdempotencyKey = ProviderIdempotencyKey(second)
		return read(ctx, req, binding, payloadHash)
	})
}

// VaultResubmissionKey reserves a single additional effect for a command.
// Changing the receipt, reason, event, request token or worker must never
// create a fresh signing slot.
func VaultResubmissionKey(original string) string {
	return "external-ca.issue:vault-resubmit-v1:" + crypto.SHA256Hex([]byte(original))
}

type VaultRefusalCheck func(context.Context, IssueRequest, string, string) error

func (s *IssuanceService) DeliverAfterVaultRefusal(ctx context.Context, m orchestrator.Message, verify VaultRefusalCheck) error {
	if verify == nil || len(m.VaultRecoverySHA256) != 64 || s.externalReplay != ExternalIssueAtMostOnce {
		return errors.New("ca: no Vault refusal grant")
	}
	return s.deliverExternalIssue(ctx, m, nil, verify)
}

func (s *IssuanceService) deliverExternalIssue(ctx context.Context, m orchestrator.Message, read VaultReadback, verify VaultRefusalCheck) error {
	if m.Destination != DestinationExternalCAIssue {
		return orchestrator.NoRequestSent(fmt.Errorf("ca: unsupported external issue destination %q", m.Destination))
	}
	var payload ExternalIssuePayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return orchestrator.NoRequestSent(fmt.Errorf("ca: decode external issue payload: %w", err))
	}
	if payload.AuthorityID != s.outboxAuthorityID {
		return orchestrator.NoRequestSent(fmt.Errorf("ca: external issue for authority %q delivered to %q", payload.AuthorityID, s.outboxAuthorityID))
	}
	if payload.ProviderTTLNanos < 0 || payload.ProviderTTLNanos > 0 && (payload.ProfileRevision == nil || payload.ProfileName == "" || payload.TTLNanos > 0 && payload.ProviderTTLNanos > payload.TTLNanos) {
		return orchestrator.NoRequestSent(errors.New("ca: invalid provider lifetime in external issuance"))
	}
	req := payload.IssueRequest()
	if req.TenantID == "" {
		req.TenantID = m.TenantID
	}
	if req.TenantID != m.TenantID {
		return orchestrator.NoRequestSent(fmt.Errorf("ca: external issue tenant mismatch"))
	}
	if req.ProviderIdempotencyKey == "" {
		req.ProviderIdempotencyKey = ProviderIdempotencyKey(m.IdempotencyKey)
	}
	if req.RequestBinding == "" {
		return orchestrator.NoRequestSent(errors.New("ca: external issue payload has no authenticated request binding"))
	}
	// A certificate already recorded under this issuance's key finishes the
	// delivery: a held issuance resumed once the CA issued it (N1-L1), or a
	// crash after recording. The provider is not called again.
	if recovered, found, err := s.recoverExternalIssue(ctx, m.TenantID, m.IdempotencyKey, req.RequestBinding); err != nil {
		return preserveOrClassifyExternalIssueError("external_ca_recovery_failed", "external CA recovery failed", err)
	} else if found {
		if err := s.recordDependentOnce(ctx, req, m.IdempotencyKey, recovered); err != nil {
			return safeExternalIssueError("external_ca_observation_failed", "external CA issuance observation failed", err)
		}
		return nil
	}
	// Every served external-CA adapter receives a stable provider token. The
	// durable certificate projection closes crash-after-record for all adapters;
	// only adapters whose receiver actually enforces that token may re-enter the
	// provider after an ambiguous pre-record failure.
	// The idempotency claim keeps only the class of a failed effect. What the CA
	// said about this order is taken before that and put back on the result.
	var answer string
	var validationRefused, interrupted bool
	var comeBack time.Time
	var retryDelay time.Duration
	var begin func(context.Context) error // set for a resumable claim
	effect := func(ctx context.Context) (result []byte, effectErr error) {
		defer func() {
			validationRefused = errors.Is(effectErr, ErrValidationRefused)
			// Neither counts as an attempt, and only while nothing was signed.
			notSubmitted := errors.Is(effectErr, ErrIssuanceNotSubmitted)
			interrupted = notSubmitted && errors.Is(effectErr, orchestrator.ErrDeliveryStopped)
			if notSubmitted {
				comeBack = comeBackAt(effectErr)
				// A DNS update may have failed and opened its zone circuit.
				// Retain its delay across idempotency error sanitization.
				retryDelay = orchestrator.MinimumRetryDelay(effectErr)
			}
			if text := AnswerText(effectErr); text != "" {
				answer = text
			}
		}()
		if recovered, found, err := s.recoverExternalIssue(ctx, m.TenantID, m.IdempotencyKey, req.RequestBinding); err != nil {
			return nil, err
		} else if found {
			return json.Marshal(recovered)
		}
		if revision := req.profileRevision; revision != nil {
			record, err := s.store.GetProfileVersion(ctx, req.TenantID, req.ProfileName, revision.Version)
			if err != nil {
				return nil, orchestrator.ConfirmedNoMutation(err)
			}
			if store.ProfileSpecDigest(record.Spec) != revision.Digest {
				return nil, orchestrator.ConfirmedNoMutation(errors.New("ca: admitted external CA profile revision differs"))
			}
			if err := resolveExternalProfile(&req, record); err != nil {
				return nil, orchestrator.ConfirmedNoMutation(err)
			}
		}
		var cert Certificate
		var err error
		// What creates a certificate has to say so first (BeginSigning). An
		// issuer that does not is taken to create one with its first request.
		if begin != nil {
			if s.signingMarkedByIssuer {
				ctx = context.WithValue(ctx, signingGateKey{}, begin)
			} else if err := begin(ctx); err != nil {
				return nil, orchestrator.ConfirmedNoMutation(err)
			}
		}
		if read != nil {
			cert, err = read(ctx, req, m.VaultRecoverySHA256, crypto.SHA256Hex(m.Payload))
		} else if verify != nil {
			// Verify the evidence before taking the second claim. Timeouts and
			// unsupported errors can only cause another verification attempt.
			if err := verify(ctx, req, m.VaultRecoverySHA256, crypto.SHA256Hex(m.Payload)); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			second := VaultResubmissionKey(m.IdempotencyKey)
			return s.idem.DoAtMostOnceEffect(ctx, m.TenantID, second, func(ctx context.Context) ([]byte, error) {
				next := req
				next.ProviderIdempotencyKey = ProviderIdempotencyKey(second)
				cert, err := s.issueTraced(ctx, next)
				if err != nil {
					safe := preserveOrClassifyExternalIssueError("external_ca_provider_failed", "Vault signing after verified refusal failed", err)
					if errors.Is(err, ErrIssuanceNotSubmitted) {
						return nil, orchestrator.ConfirmedNoMutation(safe)
					}
					return nil, safe
				}
				s.observeLifetime(m.TenantID, cert)
				return json.Marshal(cert)
			})
		} else {
			cert, err = s.issueTraced(ctx, req)
		}
		if err != nil {
			// The CA holds the request for a manager's approval: record its
			// request id, the handle that resumes this issuance once the request
			// is approved (N1-L1).
			if requestID, held := HeldRequestID(err); held {
				if recordErr := s.recordHeld(ctx, m.TenantID, m.IdempotencyKey, req, requestID); recordErr != nil {
					err = errors.Join(err, recordErr)
				}
			}
			safe := preserveOrClassifyExternalIssueError("external_ca_provider_failed", "external CA provider issuance failed", classifyRefusal(err))
			if errors.Is(err, ErrIssuanceNotSubmitted) {
				return nil, orchestrator.ConfirmedNoMutation(safe)
			}
			return nil, safe
		}
		s.observeLifetime(m.TenantID, cert)
		raw, err := json.Marshal(cert)
		if err != nil {
			return nil, safeExternalIssueError("external_ca_result_encode_failed", "external CA result encoding failed", err)
		}
		return raw, nil
	}
	var raw []byte
	var err error
	if read != nil || verify != nil {
		if _, e := s.idem.Result(ctx, m.TenantID, externalIssueResultKey(m.IdempotencyKey)); !errors.Is(e, orchestrator.ErrInProgress) {
			return errors.New("ca: Vault readback requires an unresolved original effect")
		}
		raw, err = effect(ctx)
	} else if s.externalReplay == ExternalIssueReconciled {
		raw, err = s.idem.DoDurableEffectBound(ctx, m.TenantID, externalIssueResultKey(m.IdempotencyKey), req.RequestBinding, effect)
	} else {
		// The durable certificate check above closes crash-after-record. If the
		// provider returned ambiguously before record, retain an indeterminate
		// at-most-once claim rather than risking a second certificate.
		// Until the issuer begins to sign, a worker that dies has done nothing
		// to reconcile, and the next delivery goes on.
		raw, err = s.idem.DoResumableEffect(ctx, m, externalIssueResultKey(m.IdempotencyKey),
			func(ctx context.Context, mark func(context.Context) error) ([]byte, error) {
				begin = mark
				return effect(ctx)
			})
	}
	if err != nil {
		failed := preserveOrClassifyExternalIssueError("external_ca_idempotency_failed", "external CA idempotency finalization failed", err)
		if answer != "" {
			failed = Answered(failed, answer)
		}
		if interrupted {
			return orchestrator.DeferDeliveryUntil(failed, time.Now().Add(interruptedRetryDelay))
		}
		if !comeBack.IsZero() {
			return orchestrator.DeferDeliveryUntil(failed, comeBack)
		}
		if validationRefused {
			retryDelay = max(retryDelay, validationRetryDelay(m.Attempts))
		}
		if retryDelay > 0 {
			failed = orchestrator.RetryNoSoonerThan(failed, retryDelay)
		}
		return failed
	}
	var cert Certificate
	if err := json.Unmarshal(raw, &cert); err != nil {
		return safeExternalIssueError("external_ca_result_decode_failed", "external CA result decoding failed", err)
	}
	if err := s.validateIssuedCertificate(ctx, req, cert); err != nil {
		if s.refused != nil && errors.Is(err, ErrExternalProfileRefused) {
			if handleErr := s.refused(ctx, m.IdempotencyKey, req, cert, DescribeRefusedCertificate(req, cert, err)); handleErr != nil {
				return safeExternalIssueError("external_ca_record_failed", "external CA refused certificate recording failed", handleErr)
			}
		}
		return safeExternalIssueError(enrollmentdiag.SignedProfileRefused, "external CA certificate violates the pinned profile", err)
	}
	// The upstream effect is complete once its exact response is durably
	// cached. Recording can now retry locally without calling the CA again.
	// No served response is successful until recording/notification commits.
	if err := s.record(ctx, m.TenantID, m.IdempotencyKey, req.RequestBinding, req.KeyOrigin, req.Protocol, issuedOwner(req), cert); err != nil {
		return safeExternalIssueError("external_ca_record_failed", "external CA certificate recording failed", err)
	}
	if err := s.recordDependentOnce(ctx, req, m.IdempotencyKey, cert); err != nil {
		return safeExternalIssueError("external_ca_observation_failed", "external CA issuance observation failed", err)
	}
	return nil
}

// interruptedRetryDelay is when an order that a stop interrupted is due again.
const interruptedRetryDelay = 10 * time.Second

// validationRetryDelay spaces the attempts after a CA refused a domain
// validation: 10 minutes, then twice as long each time, at most 6 hours. A
// public CA allows only a few failed validations an hour.
func validationRetryDelay(attempts int) time.Duration {
	const first, longest = 10 * time.Minute, 6 * time.Hour
	delay := first
	for ; attempts > 1 && delay < longest; attempts-- {
		delay *= 2
	}
	return min(delay, longest)
}

// Preserve a bounded signing diagnosis on the parent command. A stored error
// may predate the allowlist, so its text must never be returned directly.
func observedIssueError(lastError string, state error) error {
	if code := enrollmentdiag.ExternalSigningClass(lastError); code != "" {
		return safeExternalIssueError(code, state.Error(), state)
	}
	return state
}

// ExternalIssueObservation rebuilds a safe wait result without retaining an
// upstream error or passing its text through a public API.
func ExternalIssueObservation(err error) error {
	var receipt *externalIssueSafeError
	if !errors.As(err, &receipt) || enrollmentdiag.ExternalSigningClass(receipt.class) == "" {
		return nil
	}
	switch {
	case errors.Is(err, ErrExternalIssuePending):
		return observedIssueError(receipt.class, ErrExternalIssuePending)
	case errors.Is(err, ErrExternalIssueIncomplete):
		return observedIssueError(receipt.class, ErrExternalIssueIncomplete)
	}
	return nil
}

type externalIssueSafeError struct {
	class string
	text  string
	cause error
}

func (e *externalIssueSafeError) Error() string             { return e.text }
func (e *externalIssueSafeError) Unwrap() error             { return e.cause }
func (e *externalIssueSafeError) SafeDeliveryClass() string { return e.class }
func (e *externalIssueSafeError) Destroy() {
	var destroyer interface{ Destroy() }
	if errors.As(e.cause, &destroyer) {
		destroyer.Destroy()
	}
	e.cause = nil
}

func safeExternalIssueError(class, text string, cause error) error {
	return &externalIssueSafeError{class: class, text: text, cause: cause}
}

func preserveOrClassifyExternalIssueError(class, text string, cause error) error {
	var alreadyClassified interface{ SafeDeliveryClass() string }
	if errors.As(cause, &alreadyClassified) {
		return cause
	}
	return safeExternalIssueError(class, text, cause)
}

func (s *IssuanceService) recoverExternalIssue(ctx context.Context, tenantID, idempotencyKey, requestBinding string) (Certificate, bool, error) {
	recovered, err := s.store.GetIssuedCertificateRecovery(ctx, tenantID, idempotencyKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	if err != nil {
		return Certificate{}, false, err
	}
	if requestBinding != "" && !crypto.ConstantTimeEqual([]byte(recovered.RequestBinding), []byte(requestBinding)) {
		return Certificate{}, false, fmt.Errorf("%w: external CA issuance key belongs to a different authenticated command", store.ErrIdempotencyConflict)
	}
	if len(recovered.CertificatePEM) == 0 || recovered.Serial == "" || recovered.NotAfter == nil {
		return Certificate{}, false, errors.New("ca: durable external CA result is incomplete")
	}
	var cert Certificate
	if len(recovered.Response) > 0 {
		if err := json.Unmarshal(recovered.Response, &cert); err != nil {
			return Certificate{}, false, errors.New("ca: durable external CA response is invalid")
		}
		if !bytes.Equal(cert.CertificatePEM, recovered.CertificatePEM) || cert.Serial != recovered.Serial || cert.NotAfter.IsZero() || cert.Issuer == "" {
			return Certificate{}, false, errors.New("ca: durable external CA response does not match certificate inventory")
		}
	} else {
		cert = Certificate{
			CertificatePEM: append([]byte(nil), recovered.CertificatePEM...),
			Serial:         recovered.Serial, Issuer: recovered.Issuer, NotAfter: recovered.NotAfter.UTC(),
		}
	}
	// The certificate projection is committed immediately before the sibling
	// ca.issue observability row. A request poll can therefore see the projection
	// while the worker is still inside that final outbox transaction. Repairing
	// the idempotent sibling here closes both that live ordering window and a
	// crash-after-projection window before any served caller observes success.
	if err := s.recordIssueNotification(ctx, tenantID, idempotencyKey, cert); err != nil {
		return Certificate{}, false, err
	}
	return cert, true, nil
}

// resumeProfiledIntent matches every caller-controlled field and the worker lane.
// Only the server-selected revision can differ on a retry after a profile edit.
func (s *IssuanceService) resumeProfiledIntent(ctx context.Context, req IssueRequest, key string) (Certificate, bool, error) {
	var id int64
	var attempts, count int
	var stored []byte
	err := s.store.WithTenant(ctx, req.TenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id, attempts, count(*) OVER (),
			CASE WHEN destination = $3 AND COALESCE(NULLIF(effect_lane,''), destination) = $4
			AND COALESCE(required_agent_role,'') = '' AND required_agent_id IS NULL THEN payload END
			FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2 ORDER BY id LIMIT 1`,
			req.TenantID, key, DestinationExternalCAIssue, DestinationExternalCAIssue+":authority:"+s.outboxAuthorityID).Scan(&id, &attempts, &count, &stored)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return Certificate{}, false, nil
	}
	if err != nil {
		return Certificate{}, false, err
	}
	if count != 1 || len(stored) == 0 {
		return Certificate{}, false, store.ErrIdempotencyConflict
	}
	var pinned struct {
		Revision         *ExternalProfileRevision `json:"profile_revision"`
		ProviderTTLNanos int64                    `json:"provider_ttl_nanos"`
		IdentityID       string                   `json:"identity_id"`
	}
	if err := json.Unmarshal(stored, &pinned); err != nil {
		return Certificate{}, false, err
	}
	if expected := req.ReviewedProfileRevision; expected != nil && (pinned.Revision == nil || *expected != *pinned.Revision) {
		return Certificate{}, false, store.ErrIdempotencyConflict
	}
	cmd := newExternalIssuePayload(s.outboxAuthorityID, req)
	cmd.ProfileRevision = pinned.Revision
	cmd.ProviderTTLNanos = pinned.ProviderTTLNanos
	cmd.IdentityID = pinned.IdentityID
	raw, err := json.Marshal(cmd)
	if err != nil {
		return Certificate{}, false, err
	}
	if !bytes.Equal(raw, stored) {
		return Certificate{}, false, store.ErrIdempotencyConflict
	}
	if s.wakeOutbox != nil {
		s.wakeOutbox()
	}
	cert, err := s.waitForExternalIssue(ctx, req.TenantID, key, req.RequestBinding, id, attempts)
	return cert, true, err
}

func (s *IssuanceService) admitProfile(ctx context.Context, req *IssueRequest) error {
	if req.ProfileName == "" {
		return nil
	}
	var record store.ProfileRecord
	var err error
	if pinned := req.ReviewedProfileRevision; pinned != nil {
		record, err = s.store.GetProfileVersion(ctx, req.TenantID, req.ProfileName, pinned.Version)
		if err == nil && store.ProfileSpecDigest(record.Spec) != pinned.Digest {
			return fmt.Errorf("%w: reviewed external CA profile revision differs", ErrExternalProfileRefused)
		}
	} else {
		record, err = s.store.GetActiveProfile(ctx, req.TenantID, req.ProfileName)
	}
	if err == nil {
		req.profileRevision = &ExternalProfileRevision{Version: record.Version, Digest: store.ProfileSpecDigest(record.Spec)}
		err = resolveExternalProfile(req, record)
	} else if store.IsNotFound(err) {
		err = fmt.Errorf("%w: profile %q not found", ErrExternalProfileRefused, req.ProfileName)
	} else {
		return err
	}
	if err != nil {
		if aerr := s.auditDecision(ctx, *req, record.Version, "deny", err.Error()); aerr != nil {
			return aerr
		}
		return err
	}
	return s.auditDecision(ctx, *req, record.Version, "allow", "")
}

func resolveExternalProfile(req *IssueRequest, record store.ProfileRecord) error {
	var prof profile.CertificateProfile
	if err := json.Unmarshal(record.Spec, &prof); err != nil {
		return fmt.Errorf("issuance: decode profile %q: %w", req.ProfileName, err)
	}
	info, err := crypto.InspectCSR(req.CSR)
	if err != nil {
		return fmt.Errorf("%w: unparseable CSR", ErrExternalProfileRefused)
	}
	if err := info.CheckExternalProfileSANs(); err != nil {
		return fmt.Errorf("%w: %w", ErrExternalProfileRefused, err)
	}
	names := profileDNSNames(info, req.DNSNames)
	if err := info.CheckExternalProfileSubject(names); err != nil {
		return fmt.Errorf("%w: %w", ErrExternalProfileRefused, err)
	}
	usages := req.RequestedEKUs
	if len(usages) == 0 {
		usages = info.RequestedEKUs
	} else {
		for _, eku := range info.RequestedEKUs {
			if !slices.Contains(usages, eku) {
				return fmt.Errorf("%w: CSR usage %q is outside the requested usages", ErrExternalProfileRefused, eku)
			}
		}
	}
	if req.TTL <= 0 && prof.DefaultValidity > 0 {
		// The authority may still shorten it; the signed result is checked
		// against the pinned profile.
		req.TTL = time.Duration(prof.DefaultValidity)
	}
	if err := prof.Validate(profile.Request{
		KeyAlgorithm: info.KeyAlgorithm, KeyBits: info.KeyBits, RequestedEKUs: usages,
		TTL: req.TTL, DNSNames: names, IPAddresses: info.IPAddresses,
		EmailAddresses: info.EmailAddresses, URIs: info.URIs, Protocol: req.Protocol,
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrExternalProfileRefused, err)
	}
	req.resolvedProfile = &prof
	req.resolvedEKUs = slices.Clone(usages)
	if len(info.RequestedEKUs) > 0 {
		req.resolvedEKUs = slices.Clone(info.RequestedEKUs)
	}
	return nil
}

// profileDNSNames returns every DNS name the profile must vet: the CSR's own
// SANs UNION the request's DNSNames.
//
// Preferring one over the other was a policy bypass. In-process CAs take the
// issued certificate's names from the CSR, but several external-CA adapters
// (see internal/ca/{digicert,venafi,awspca,...}) build the UPSTREAM order's
// CN/SANs from req.DNSNames instead — so whenever the CSR carried any SAN, the
// req.DNSNames set went to the upstream CA having never been checked against the
// tenant's profile suffix policy. Validating the union means every name that
// could reach a certificate, by either route, has to satisfy the profile.
func profileDNSNames(info crypto.CSRInfo, fallback []string) []string {
	hint := max(len(info.DNSNames), len(fallback))
	seen := make(map[string]struct{}, hint)
	out := make([]string, 0, hint)
	for _, group := range [][]string{info.DNSNames, fallback} {
		for _, name := range group {
			key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			if key == "" {
				continue
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, name)
		}
	}
	return out
}

// recordIntent durably records the external CA call before any provider request
// is attempted (AN-6). Replays reuse the same row so retries cannot create a
// second upstream side effect without an already-recorded local intent.
func (s *IssuanceService) recordIntent(ctx context.Context, tenantID, key string, req IssueRequest) error {
	payload, err := json.Marshal(struct {
		ProviderIdempotencyKey string   `json:"provider_idempotency_key"`
		DNSNames               []string `json:"dns_names,omitempty"`
		Profile                string   `json:"profile,omitempty"`
		Protocol               string   `json:"protocol,omitempty"`
	}{
		ProviderIdempotencyKey: req.ProviderIdempotencyKey,
		DNSNames:               req.DNSNames,
		Profile:                req.ProfileName,
		Protocol:               req.Protocol,
	})
	if err != nil {
		return err
	}
	return s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID:       tenantID,
			Destination:    DestinationExternalCAIssue,
			IdempotencyKey: key,
			Payload:        payload,
			EffectLane:     DestinationExternalCAIssue + ":authority:" + s.ca.Name(),
		})
		return err
	})
}

// auditDecision emits the profile-gated issuance decision as an AN-2 event; the
// actor is attached from the request context. A nil log (audit not wired) is a
// no-op, but the decision (the returned error path) still holds.
func (s *IssuanceService) auditDecision(ctx context.Context, req IssueRequest, version int, decision, reason string) error {
	if s.log == nil {
		return nil
	}
	payload, err := json.Marshal(struct {
		Profile  string `json:"profile"`
		Version  int    `json:"version"`
		Decision string `json:"decision"`
		Reason   string `json:"reason,omitempty"`
		Protocol string `json:"protocol,omitempty"`
	}{req.ProfileName, version, decision, reason, req.Protocol})
	if err != nil {
		return err
	}
	_, err = s.log.Append(ctx, events.Event{Type: "issuance.profile_evaluated", TenantID: req.TenantID, Data: payload})
	return err
}

// record appends the public issued-certificate fact and projects inventory before
// writing the downstream ca.issue notification. The event is the reconstructable
// source of truth (AN-2); idempotency_keys is only a bounded response cache.
// inheritReplacedOwner gives a request that names no owner the owner of the certificate that it
// replaces, when the protocol proved which one that is.
func (s *IssuanceService) inheritReplacedOwner(ctx context.Context, req *IssueRequest) error {
	if req.OwnerID != "" || len(req.RenewsLeafDER) == 0 || s.store == nil {
		return nil
	}
	prior, err := s.store.GetCertificateByFingerprint(ctx, req.TenantID, crypto.SHA256Hex(req.RenewsLeafDER))
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if prior.OwnerID != nil {
		req.OwnerID = *prior.OwnerID
	}
	return nil
}

// issuedOwner is the owner the issued certificate is recorded with: the one the request carries,
// or else the default owner of the profile that it was issued under.
func issuedOwner(req IssueRequest) string {
	if req.OwnerID != "" {
		return req.OwnerID
	}
	if req.resolvedProfile != nil {
		return req.resolvedProfile.DefaultOwnerID
	}
	return ""
}

func (s *IssuanceService) record(ctx context.Context, tenantID, key, requestBinding, keyOrigin, protocol, ownerID string, cert Certificate) error {
	if s.log != nil {
		info, err := certinfo.Inspect(cert.CertificatePEM)
		if err != nil {
			return fmt.Errorf("ca: inspect issued certificate: %w", err)
		}
		leafDER, err := certinfo.LeafDER(cert.CertificatePEM)
		if err != nil {
			return fmt.Errorf("ca: extract issued certificate DER: %w", err)
		}
		caID := s.outboxAuthorityID
		if caID != "" {
			if err := uuid.Validate(caID); err != nil {
				// External registry IDs are UUIDs in production configuration. A
				// legacy non-UUID test/plugin name remains useful inventory source
				// metadata but cannot populate the UUID CA revocation relation.
				caID = ""
			}
		}
		notBefore, notAfter := info.NotBefore.UTC(), info.NotAfter.UTC()
		issuanceResponse, err := json.Marshal(cert)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(projections.CertificateRecorded{
			ID:   ExternalCertificateID(tenantID, key),
			CAID: caID, OwnerID: optionalOwner(ownerID), Subject: info.Subject, SANs: info.Names(),
			Issuer: info.Issuer, Serial: info.SerialNumber, Fingerprint: info.SHA256Fingerprint,
			KeyAlgorithm: info.KeyAlgorithm, NotBefore: &notBefore, NotAfter: &notAfter,
			Source: "external-ca:" + s.outboxAuthorityID, CertificateDER: leafDER,
			CertificatePEM:         append([]byte(nil), cert.CertificatePEM...),
			IssuanceResponse:       issuanceResponse,
			IssuanceIdempotencyKey: key, IssuanceRequestBinding: requestBinding,
			KeyOrigin: keyOrigin,
			// A244-L4: the enrollment path the caller named to the profile check.
			EnrollmentProtocol: protocol,
		})
		if err != nil {
			return err
		}
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(tenantID+"\x00certificate.recorded\x00"+key)).String()
		// The metadata fence must cover the source append itself. Appending
		// first lets a concurrent local issuance project a later sequence and
		// strands this retained external leaf behind the shared watermark.
		err = orchestrator.NewOrchestrator(s.log, s.store, s.outbox).RecordCertificateEvent(ctx, events.Event{
			ID: eventID, Type: projections.EventCertificateRecorded, TenantID: tenantID, Data: payload,
			// A host CSR key that names its job by the tenant's reference
			// records at the reference version (C0543).
			SchemaVersion: projections.CertificateRecordingSchema(events.DefaultSchemaVersion, key),
		})
		if err != nil {
			return err
		}
	}

	return s.recordIssueNotification(ctx, tenantID, key, cert)
}

func (s *IssuanceService) recordIssueNotification(ctx context.Context, tenantID, key string, cert Certificate) error {
	payload, err := json.Marshal(struct {
		Serial string `json:"serial"`
		Issuer string `json:"issuer"`
	}{cert.Serial, cert.Issuer})
	if err != nil {
		return err
	}
	return s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID:       tenantID,
			Destination:    "ca.issue",
			IdempotencyKey: IssueRecordIdempotencyKey(key),
			Payload:        payload,
		})
		return err
	})
}

func (s *IssuanceService) recordDependentOnce(ctx context.Context, req IssueRequest, idempotencyKey string, cert Certificate) error {
	if s.dependentRecorder == nil {
		return nil
	}
	_, err := s.idem.Do(ctx, req.TenantID, dependentRecordIdempotencyKey(idempotencyKey), func(ctx context.Context) ([]byte, error) {
		if err := s.recordDependent(ctx, req, idempotencyKey, cert); err != nil {
			return nil, err
		}
		return []byte(`{"recorded":true}`), nil
	})
	return err
}

func (s *IssuanceService) recordDependent(ctx context.Context, req IssueRequest, idempotencyKey string, cert Certificate) error {
	keyID := s.outboxAuthorityID
	if keyID == "" && s.ca != nil {
		keyID = s.ca.Name()
	}
	if keyID == "" {
		keyID = cert.Issuer
	}
	dependentID := cert.Serial
	if dependentID == "" && len(cert.CertificatePEM) > 0 {
		dependentID = crypto.SHA256Hex(cert.CertificatePEM)
	}
	return s.dependentRecorder.RecordDependent(ctx, dependents.Record{
		TenantID:         req.TenantID,
		ProtectedByKeyID: keyID,
		Kind:             dependents.KindCredential,
		DependentID:      dependentID,
		IdempotencyKey:   idempotencyKey,
		Source:           "ca.issue",
		Metadata: map[string]string{
			"issuer": cert.Issuer,
			"serial": cert.Serial,
		},
	})
}

func optionalOwner(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}
