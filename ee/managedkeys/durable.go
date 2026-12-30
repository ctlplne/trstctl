// SPDX-License-Identifier: LicenseRef-trstctl-EE

package managedkeys

// Durable served managed-key composition. API handlers append a requested
// event whose projection atomically creates the tenant read row and
// managedkey.command outbox entry. The licensed outbox handler is the sole
// caller of the isolated signer's ManageKey RPC. Completion is another event,
// so restart/rebuild uses PostgreSQL + NATS rather than process-local maps.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/editionseam"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/managedkeystate"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

const managedKeyCommandDestination = "managedkey.command"

type durableService struct {
	store         *store.Store
	log           *events.Log
	selection     ProviderSelection
	approvals     api.ExactApprovalChecker
	loadOperation func(context.Context, string, string) (store.ManagedKeyOperation, error)
	loadKey       func(context.Context, string, string, string) (store.ManagedKey, error)
	waitDuration  time.Duration
}

func (s *durableService) operation(ctx context.Context, tenantID, operationID string) (store.ManagedKeyOperation, error) {
	if s.loadOperation != nil {
		return s.loadOperation(ctx, tenantID, operationID)
	}
	return s.store.GetManagedKeyOperation(ctx, tenantID, operationID)
}

func (s *durableService) key(ctx context.Context, tenantID, provider, keyID string) (store.ManagedKey, error) {
	if s.loadKey != nil {
		return s.loadKey(ctx, tenantID, provider, keyID)
	}
	return s.store.GetManagedKey(ctx, tenantID, provider, keyID)
}

// ProviderSelection is the providers the deployment runs at once (A199), the
// default a key goes to when neither the request nor its tenant names one, and
// the tenants pinned to one provider. Names are the durable provider names.
type ProviderSelection struct {
	Default string
	Enabled []string
	Tenants map[string]string
	// KeyLimits caps, per provider, the keys one tenant may hold there.
	KeyLimits map[string]int
}

// SelectionFromConfig is the deployment's managed_keys provider selection.
func SelectionFromConfig(cfg config.ManagedKeys) ProviderSelection {
	selection := ProviderSelection{Default: cfg.DefaultProvider(), Enabled: cfg.EnabledProviders(), Tenants: map[string]string{},
		KeyLimits: cfg.TenantKeyLimits}
	for _, pin := range cfg.TenantProviders {
		selection.Tenants[pin.TenantID] = pin.Provider
	}
	return selection
}

// normalized is the selection in durable provider names.
func (p ProviderSelection) normalized() ProviderSelection {
	out := ProviderSelection{Default: normalizeProvider(p.Default), Tenants: make(map[string]string, len(p.Tenants)), KeyLimits: p.KeyLimits}
	for _, name := range p.Enabled {
		if name = normalizeProvider(name); name != "" && !slices.Contains(out.Enabled, name) {
			out.Enabled = append(out.Enabled, name)
		}
	}
	if len(out.Enabled) == 0 && out.Default != "" {
		out.Enabled = []string{out.Default}
	}
	for tenantID, name := range p.Tenants {
		out.Tenants[tenantID] = normalizeProvider(name)
	}
	return out
}

// NewDurableFactory returns the production managed-key API service. It does not
// receive a provider backend or signer client and therefore cannot make an
// external call from the HTTP transaction.
func NewDurableFactory(selection ProviderSelection) server.ManagedKeyServiceFactory {
	selection = selection.normalized()
	return func(d server.ManagedKeyServiceDeps) (api.ManagedKeyService, error) {
		if d.Store == nil || d.Log == nil {
			return nil, errors.New("managedkeys: durable store and event log are required")
		}
		if selection.Default == "" || !slices.Contains(selection.Enabled, selection.Default) {
			return nil, errors.New("managedkeys: a signer-local provider selection is required")
		}
		if d.ApprovalChecker == nil {
			return nil, errors.New("managedkeys: durable destructive commands require exact one-shot approval authority")
		}
		svc := &durableService{store: d.Store, log: d.Log, selection: selection, approvals: d.ApprovalChecker}
		return svc, nil
	}
}

// generationProvider is the provider a tenant's new key goes to: the
// requested one, else the tenant's pin, else the default. A pinned tenant may
// name only its pin, and every provider must be one the deployment runs.
func (s *durableService) generationProvider(tenantID, requested string) (string, error) {
	provider := normalizeProvider(requested)
	pinned, isPinned := s.selection.Tenants[tenantID]
	switch {
	case isPinned && strings.TrimSpace(requested) == "":
		provider = pinned
	case isPinned && provider != pinned:
		return "", api.ErrManagedKeyProviderNotAllowed
	case strings.TrimSpace(requested) == "":
		provider = s.selection.Default
	}
	if !slices.Contains(s.selection.Enabled, provider) {
		return "", api.ErrManagedKeyProviderNotAllowed
	}
	return provider, nil
}

// keyProvider is the provider an action's key is under: the named one, or the
// only running provider that holds a key with this handle for the tenant.
func (s *durableService) keyProvider(ctx context.Context, tenantID, requested, keyID string) (string, error) {
	if strings.TrimSpace(requested) != "" {
		provider := normalizeProvider(requested)
		if !slices.Contains(s.selection.Enabled, provider) {
			return "", api.ErrManagedKeyProviderNotAllowed
		}
		return provider, nil
	}
	var found []string
	for _, candidate := range s.selection.Enabled {
		_, err := s.key(ctx, tenantID, candidate, keyID)
		switch {
		case err == nil:
			found = append(found, candidate)
		case !errors.Is(err, pgx.ErrNoRows):
			return "", err
		}
	}
	switch len(found) {
	case 0:
		return "", ErrUnknownKey
	case 1:
		return found[0], nil
	default:
		return "", api.ErrManagedKeyAmbiguous
	}
}

// NewDurableOutboxFactory installs the only production caller of
// signing.Client.ManageKey.
func NewDurableOutboxFactory() editionseam.LicensedOutboxFactory {
	return NewDurableOutboxFactoryWithWritable(nil)
}

// NewDurableOutboxFactoryWithWritable is NewDurableOutboxFactory with a license
// read-only check (C0431): while writable returns false a queued generate or
// rotate is not sent to the signer. Revoke, zeroize and verify_custody still
// run. Nil means always writable.
func NewDurableOutboxFactoryWithWritable(writable func() bool) editionseam.LicensedOutboxFactory {
	return func(d editionseam.LicensedOutboxDeps) (editionseam.LicensedOutboxHandler, error) {
		if d.Store == nil || d.Log == nil {
			return nil, errors.New("managedkeys: outbox handler requires store and event log")
		}
		return &durableOutboxHandler{store: d.Store, log: d.Log, signer: d.ManagedKeyCustody, writable: writable}, nil
	}
}

func normalizeProvider(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "", "aws", "aws-kms":
		return "aws-kms"
	case "azure", "azure-kv", "azure-key-vault", "azure-managed-hsm":
		return "azure-key-vault"
	case "gcp", "gcp-kms":
		return "gcp-kms"
	case "pkcs11", "pkcs#11":
		return "pkcs11"
	case "tpm", "tpm2":
		return "tpm2"
	case "yubihsm", "yubihsm2":
		return "yubihsm2"
	default:
		return strings.ToLower(strings.TrimSpace(provider))
	}
}

func (s *durableService) Generate(ctx context.Context, tenantID, provider string, alg crypto.Algorithm, idempotencyKey, requestBinding string) (Result, error) {
	return s.submit(ctx, tenantID, provider, "", "", ActionGenerate, alg, idempotencyKey, requestBinding)
}

func (s *durableService) Rotate(ctx context.Context, tenantID, provider, keyID, requester, idempotencyKey, requestBinding string) (Result, error) {
	return s.submit(ctx, tenantID, provider, keyID, requester, ActionRotate, "", idempotencyKey, requestBinding)
}

func (s *durableService) Revoke(ctx context.Context, tenantID, provider, keyID, requester, idempotencyKey, requestBinding string) (Result, error) {
	return s.submit(ctx, tenantID, provider, keyID, requester, ActionRevoke, "", idempotencyKey, requestBinding)
}

func (s *durableService) Zeroize(ctx context.Context, tenantID, provider, keyID, requester, idempotencyKey, requestBinding string) (Result, error) {
	return s.submit(ctx, tenantID, provider, keyID, requester, ActionZeroize, "", idempotencyKey, requestBinding)
}

func (s *durableService) VerifyCustody(ctx context.Context, tenantID, provider, keyID, requester, idempotencyKey, requestBinding string) (Result, error) {
	return s.submit(ctx, tenantID, provider, keyID, requester, ActionVerifyCustody, "", idempotencyKey, requestBinding)
}

func (s *durableService) submit(ctx context.Context, tenantID, requestedProvider, keyID, requester, action string, alg crypto.Algorithm, idempotencyKey, requestBinding string) (Result, error) {
	if tenantID == "" {
		return Result{}, ErrTenantRequired
	}
	if idempotencyKey == "" {
		return Result{}, errors.New("managedkeys: idempotency key is required")
	}
	if requestBinding == "" {
		return Result{}, errors.New("managedkeys: authenticated request binding is required")
	}
	if action == ActionGenerate && alg == "" {
		return Result{}, errors.New("managedkeys: generation algorithm is required")
	}
	if action != ActionGenerate {
		if keyID == "" {
			return Result{}, ErrKeyRefRequired
		}
	}
	operationID, err := durableOperationID(tenantID, idempotencyKey)
	if err != nil {
		return Result{}, err
	}
	command := projections.ManagedKeyCommand{
		OperationID: operationID, Action: strings.TrimPrefix(action, "managedkey:"),
		KeyID: keyID, Algorithm: string(alg), RequestBinding: requestBinding,
	}
	if existing, getErr := s.operation(ctx, tenantID, operationID); getErr == nil {
		// A replay is the original command: it keeps the provider the original
		// resolved unless this request names one, which must then be the same.
		command.Provider = existing.Provider
		if strings.TrimSpace(requestedProvider) != "" {
			command.Provider = normalizeProvider(requestedProvider)
		}
		if !managedKeyCommandMatches(existing, command, action == ActionGenerate) {
			return Result{}, fmt.Errorf("%w: managed-key command differs", orchestrator.ErrIdempotencyConflict)
		}
		// The durable operation owns replay after the general HTTP recorder has
		// expired. Return/wait before consulting current key or approval state: an
		// exact replay is the original command, not a new authorization decision.
		return s.wait(ctx, tenantID, operationID)
	} else if !errors.Is(getErr, pgx.ErrNoRows) {
		return Result{}, getErr
	}
	if action == ActionGenerate {
		command.Provider, err = s.generationProvider(tenantID, requestedProvider)
	} else {
		command.Provider, err = s.keyProvider(ctx, tenantID, requestedProvider, keyID)
	}
	if err != nil {
		return Result{}, err
	}
	if action != ActionGenerate {
		key, err := s.key(ctx, tenantID, command.Provider, keyID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return Result{}, ErrUnknownKey
			}
			return Result{}, err
		}
		alg = crypto.Algorithm(key.Algorithm)
		if key.Version < 0 {
			return Result{}, store.ErrApprovalDrifted
		}
		command.Algorithm = string(alg)
		if action == ActionVerifyCustody {
			if key.State != "active" {
				return Result{}, fmt.Errorf("managedkeys: custody verification requires an active lifecycle key")
			}
		} else {
			command.Requester = requester
			command.FromState = key.State
			command.TargetVersion = uint64(key.Version)
			command.ToState, _ = projections.ManagedKeyCommandTargetState(command.Action, command.Provider)
			command.IdempotencyKeyDigest = projections.ManagedKeyIdempotencyKeyDigest(idempotencyKey)
			evidence, err := projections.ManagedKeyApprovalEvidence(command)
			if err != nil {
				return Result{}, err
			}
			command.ApprovalEvidenceRefs = evidence
			if s.approvals == nil {
				return Result{}, fmt.Errorf("%w: exact one-shot approval authority is unavailable", ErrNotApproved)
			}
			authority, approved, reason := s.approvals.AuthorizeApproval(ctx, api.ApprovalIntent{
				TenantID: tenantID, ResourceKind: "managed_key", ResourceID: keyID,
				ResourceName: keyID, Action: action, Requester: requester,
				FromState: key.State, ToState: command.ToState, TargetVersion: uint64(key.Version),
				Reason: "authorize one exact managed-key " + command.Action + " command", EvidenceRefs: evidence,
			})
			if authority.Failure != nil {
				return Result{}, authority.Failure
			}
			if !approved {
				// Another copy of the same request may have committed while this one
				// was opening/checking the authority. Durable operation state wins over
				// a now-consumed approval on an exact replay.
				if replay, replayErr := s.operation(ctx, tenantID, operationID); replayErr == nil &&
					managedKeyCommandMatches(replay, command, false) {
					return s.wait(ctx, tenantID, operationID)
				}
				if reason == "" {
					reason = "an exact approved operation request is required"
				}
				if authority.Disposition == api.ApprovalDispositionPending && authority.RequestID != "" && authority.IntentDigest != "" {
					return Result{}, &api.ManagedKeyApprovalPendingError{
						RequestID: authority.RequestID, IntentDigest: authority.IntentDigest, Reason: reason,
					}
				}
				return Result{}, fmt.Errorf("%w: %s", ErrNotApproved, reason)
			}
			command.Approval = &store.OperationApprovalUse{
				RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
				Requester: authority.Requester, ResourceKind: authority.ResourceKind,
				ResourceID: authority.ResourceID, Action: authority.Action,
				FromState: authority.FromState, ToState: authority.ToState,
				TargetVersion: authority.TargetVersion, RequiredApprovals: authority.RequiredApprovals,
			}
		}
	}
	payload, err := json.Marshal(command)
	if err != nil {
		return Result{}, err
	}
	eventID := uuid.NewSHA1(uuid.NameSpaceOID,
		[]byte("managed-key-command\x00"+tenantID+"\x00"+operationID)).String()
	schemaVersion := events.DefaultSchemaVersion
	if command.Approval != nil {
		schemaVersion = projections.ManagedKeyApprovalEventSchemaVersion
	}
	err = s.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		eventTime := time.Now().UTC()
		if command.Approval != nil {
			if _, err := s.store.ValidateManagedKeyApprovalCommandTx(ctx, tx, tenantID,
				*command.Approval, command.KeyID, command.ApprovalEvidenceRefs); err != nil {
				return err
			}
			if _, err := s.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID,
				*command.Approval, eventTime); err != nil {
				return err
			}
			locked, err := s.store.ManagedKeyApprovalTargetTx(ctx, tx, tenantID, command.Provider, command.KeyID, true)
			if err != nil {
				return err
			}
			if locked.Algorithm != command.Algorithm || locked.State != command.FromState ||
				locked.Version < 0 || uint64(locked.Version) != command.TargetVersion {
				return store.ErrApprovalDrifted
			}
		}
		// Each rotation allocates a successor while the source is retained.
		if action == ActionGenerate || action == ActionRotate {
			// C0080: a provider's key space is shared by every tenant. Refuse
			// before the event exists, so a refused request leaves no command.
			if err := s.store.ReserveManagedKeySlotTx(ctx, tx, tenantID, command.Provider,
				managedkeystate.TenantKeyLimit(s.selection.KeyLimits, command.Provider), eventTime); err != nil {
				return err
			}
		}
		event, err := s.log.Append(ctx, events.Event{
			ID: eventID, Type: projections.EventManagedKeyCommandRequested,
			TenantID: tenantID, Time: eventTime,
			SchemaVersion: schemaVersion, Data: payload,
		})
		if err != nil {
			return err
		}
		if event.ID != eventID || event.Type != projections.EventManagedKeyCommandRequested ||
			event.TenantID != tenantID || schemaVersionOfManagedKeyEvent(event) != schemaVersion ||
			!bytes.Equal(event.Data, payload) {
			return fmt.Errorf("%w: canonical managed-key event differs", orchestrator.ErrIdempotencyConflict)
		}
		return projections.New(s.store).ApplyTx(ctx, tx, event)
	})
	if err != nil {
		if existing, getErr := s.operation(ctx, tenantID, operationID); getErr == nil &&
			managedKeyCommandMatches(existing, command, action == ActionGenerate) {
			return s.wait(ctx, tenantID, operationID)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return Result{}, fmt.Errorf("%w: managed-key operation already binds a different command", orchestrator.ErrIdempotencyConflict)
		}
		if errors.Is(err, store.ErrManagedKeyLimitReached) {
			return Result{}, api.ErrManagedKeyLimitReached
		}
		if managedKeyApprovalFailure(err) {
			return Result{}, fmt.Errorf("%w: %v", ErrNotApproved, err)
		}
		return Result{}, err
	}
	return s.wait(ctx, tenantID, operationID)
}

func schemaVersionOfManagedKeyEvent(event events.Event) int {
	if event.SchemaVersion == 0 {
		return events.DefaultSchemaVersion
	}
	return event.SchemaVersion
}

func managedKeyApprovalFailure(err error) bool {
	return errors.Is(err, store.ErrApprovalRequestNotFound) ||
		errors.Is(err, store.ErrApprovalDigestMismatch) ||
		errors.Is(err, store.ErrApprovalSelfDecision) ||
		errors.Is(err, store.ErrApprovalExpired) ||
		errors.Is(err, store.ErrApprovalSuperseded) ||
		errors.Is(err, store.ErrApprovalConsumed) ||
		errors.Is(err, store.ErrApprovalDrifted) ||
		errors.Is(err, store.ErrApprovalNotReady)
}

func managedKeyCommandMatches(existing store.ManagedKeyOperation, requested projections.ManagedKeyCommand, compareAlgorithm bool) bool {
	if !crypto.ConstantTimeEqual([]byte(existing.RequestBinding), []byte(requested.RequestBinding)) {
		return false
	}
	if existing.OperationID != requested.OperationID || existing.Provider != requested.Provider || existing.Action != requested.Action || existing.KeyID != requested.KeyID {
		return false
	}
	return !compareAlgorithm || existing.Algorithm == requested.Algorithm
}

func (s *durableService) wait(ctx context.Context, tenantID, operationID string) (Result, error) {
	// Provider retries belong to the durable outbox, not the HTTP request. Keep
	// the synchronous fast path short enough to return a pollable receipt before
	// an upstream gateway can close the request.
	duration := s.waitDuration
	if duration <= 0 {
		duration = 2 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	// A261-O1: a read that fails because this wait's own budget ran out is
	// the same outcome as the timer below: the command is already durable,
	// so the caller gets its pollable receipt. A driver may report that
	// expiry as cancellation, and the completed key's read can cross the
	// same budget. The caller's own cancellation and a read that failed
	// before the budget ran out stay failures.
	ownBudgetSpent := func(err error) bool {
		return ctx.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(waitCtx.Err(), context.DeadlineExceeded))
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		op, err := s.operation(waitCtx, tenantID, operationID)
		if err != nil {
			if ownBudgetSpent(err) {
				return Result{}, &api.ManagedKeyOperationPendingError{OperationID: operationID}
			}
			return Result{}, err
		}
		switch op.Status {
		case "completed":
			key, err := s.key(waitCtx, tenantID, op.Provider, op.ResultKeyID)
			if err != nil {
				if ownBudgetSpent(err) {
					return Result{}, &api.ManagedKeyOperationPendingError{OperationID: operationID}
				}
				return Result{}, err
			}
			return Result{Provider: key.Provider, KeyID: key.KeyID, Algorithm: crypto.Algorithm(key.Algorithm), Version: key.Version, State: managedkeystate.PublicState(key.Provider, key.State), PublicDER: key.PublicDER,
				CustodyStatus: key.CustodyStatus, CustodyCheckedAt: key.CustodyCheckedAt}, nil
		case "failed":
			if op.LastError == managedkeystate.SignerCapacityFailure {
				return Result{}, api.ErrManagedKeyLimitReached
			}
			return Result{}, fmt.Errorf("managedkeys: signer operation failed: %s", op.LastError)
		}
		select {
		case <-waitCtx.Done():
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return Result{}, &api.ManagedKeyOperationPendingError{OperationID: operationID}
			}
			return Result{}, fmt.Errorf("managedkeys: wait for durable outbox result: %w", waitCtx.Err())
		case <-ticker.C:
		}
	}
}

func durableOperationID(tenantID, idempotencyKey string) (string, error) {
	digest, err := crypto.Digest(crypto.SHA256, []byte(tenantID+"\x00"+idempotencyKey))
	if err != nil {
		return "", err
	}
	return "managedkey:" + hex.EncodeToString(digest), nil
}

type durableOutboxHandler struct {
	store         *store.Store
	log           *events.Log
	signer        editionseam.ManagedKeyCustody
	loadOperation func(context.Context, string, string) (store.ManagedKeyOperation, error)
	writable      func() bool
}

func (h *durableOutboxHandler) operation(ctx context.Context, tenantID, operationID string) (store.ManagedKeyOperation, error) {
	if h.loadOperation != nil {
		return h.loadOperation(ctx, tenantID, operationID)
	}
	return h.store.GetManagedKeyOperation(ctx, tenantID, operationID)
}

// DeliverLicensedTerminalFailure makes the user-visible managed-key operation
// terminal before the generic outbox row is dead-lettered. The raw signer/provider
// error is intentionally not persisted because upstream error strings can contain
// credentials; the outbox exposes a sanitized retry-budget status separately.
func (h *durableOutboxHandler) DeliverLicensedTerminalFailure(ctx context.Context, message orchestrator.Message, cause error) (bool, error) {
	if message.Destination != managedKeyCommandDestination {
		return false, nil
	}
	var command projections.ManagedKeyCommand
	if err := json.Unmarshal(message.Payload, &command); err != nil {
		return true, fmt.Errorf("managedkeys: decode terminal command: %w", err)
	}
	if command.OperationID == "" || command.OperationID != message.IdempotencyKey || command.RequestBinding == "" {
		return true, errors.New("managedkeys: terminal command identity is invalid")
	}
	if message.EffectLane != store.ManagedKeyEffectLane(command.Provider, command.KeyID, command.OperationID) {
		return true, errors.New("managedkeys: terminal command effect lane is invalid")
	}
	stored, err := h.operation(ctx, message.TenantID, command.OperationID)
	if err != nil {
		return true, fmt.Errorf("managedkeys: load terminal command identity: %w", err)
	}
	if stored.OutboxID != message.ID || !managedKeyCommandMatches(stored, command, true) {
		return true, errors.New("managedkeys: terminal outbox payload does not match its durable operation")
	}
	if stored.Status == "completed" || stored.Status == "failed" {
		return true, nil
	}
	if stored.Status != "queued" {
		return true, fmt.Errorf("managedkeys: terminal command has invalid durable status %q", stored.Status)
	}
	deletionPending := false
	cloud := normalizeProvider(command.Provider)
	if azureProofCommand(command) || ((cloud == "aws-kms" || cloud == "gcp-kms") && (command.Action == "generate" || command.Action == "rotate")) {
		// A terminal outbox decision, unlike an RPC timeout, retires a pending
		// proof. A lost reply may instead have completed the original command.
		if h.signer == nil {
			return true, errors.New("managedkeys: signer unavailable for proof reconciliation")
		}
		rollback := signing.ManagedKeyProofRollback(isolatedManagedKeyCommand(message, command))
		result, err := h.signer.ManageKey(ctx, rollback)
		if err != nil {
			return true, err
		}
		if result.State == "active" {
			if _, err := h.completeDelivery(ctx, message, command, result); err != nil {
				return true, err
			}
			// Let the usual completed-row path acknowledge the recovered result,
			// instead of dead-lettering a command that already succeeded.
			return true, orchestrator.DeferDelivery(errors.New("managedkeys: recovered completed proof"))
		}
		if result.State == signing.ManagedKeyAllocationUnconfirmed && !azureProofCommand(command) && len(result.PublicDER) == 0 && result.KeyID == rollback.KeyID && result.Provider == rollback.Provider && result.Algorithm == rollback.Algorithm {
			// Keep this exact command, its FIFO position and its capacity slot.
			// A later delivery can read back the original allocation by operation.
			return true, orchestrator.DeferDeliveryUntil(errors.New("managedkeys: provider allocation unconfirmed, check the original operation in provider inventory"), time.Now().Add(time.Minute))
		}
		deletionPending = result.State == managedkeystate.DeletionPending
		if result.State == signing.ManagedKeyCleanupUnconfirmed && !azureProofCommand(command) {
			deletionPending = true
			cause = errProofCleanupUnconfirmed
		}
		if (!deletionPending && result.State != "cancelled") || len(result.PublicDER) != 0 || result.KeyID != rollback.KeyID || result.Provider != rollback.Provider || result.Algorithm != rollback.Algorithm {
			return true, errors.New("managedkeys: unexpected proof reconciliation result")
		}
	}
	payload, err := managedKeyTerminalFailurePayload(command, deletionPending, cause)
	if err != nil {
		return true, err
	}
	event, err := h.log.Append(ctx, events.Event{
		Type: projections.EventManagedKeyCommandFailed, TenantID: message.TenantID, Data: payload,
		SchemaVersion: projections.ManagedKeyFailureEventSchemaVersion,
	})
	if err != nil {
		return true, err
	}
	return true, projections.New(h.store).Apply(ctx, event)
}

var errProofCleanupUnconfirmed = errors.New("provider cleanup unconfirmed")

func managedKeyTerminalFailurePayload(command projections.ManagedKeyCommand, deletionPending bool, cause error) ([]byte, error) {
	reason := "isolated signer operation exhausted its retry budget"
	if (command.Action == "generate" || command.Action == "rotate") && signing.IsManagedKeyTenantLimit(cause) {
		reason = managedkeystate.SignerCapacityFailure
	}
	if deletionPending {
		reason = "proof failed and provider deletion is pending. The key still counts toward the tenant limit"
		if errors.Is(cause, errProofCleanupUnconfirmed) {
			reason = "proof failed and provider cleanup is unconfirmed. Check the provider inventory. The key still counts toward the tenant limit"
		}
	}
	return json.Marshal(projections.ManagedKeyCommandFailed{
		OperationID:     command.OperationID,
		RequestBinding:  command.RequestBinding,
		Provider:        command.Provider,
		Action:          command.Action,
		KeyID:           command.KeyID,
		Error:           reason,
		DeletionPending: deletionPending,
	})
}

func (h *durableOutboxHandler) DeliverLicensed(ctx context.Context, message orchestrator.Message) (bool, error) {
	if message.Destination != managedKeyCommandDestination {
		return false, nil
	}
	var command projections.ManagedKeyCommand
	if err := json.Unmarshal(message.Payload, &command); err != nil {
		return true, fmt.Errorf("managedkeys: decode outbox command: %w", err)
	}
	if command.OperationID != message.IdempotencyKey || command.OperationID == "" || command.Provider == "" || command.Action == "" || command.Algorithm == "" || command.RequestBinding == "" {
		return true, errors.New("managedkeys: outbox command identity is invalid")
	}
	if message.EffectLane != store.ManagedKeyEffectLane(command.Provider, command.KeyID, command.OperationID) {
		return true, errors.New("managedkeys: outbox command effect lane is invalid")
	}
	if h.writable != nil && !h.writable() {
		switch strings.TrimPrefix(command.Action, "managedkey:") {
		case "generate", "rotate":
			// Retryable: the command stays queued and runs if the license is renewed.
			return true, orchestrator.DeferDelivery(errors.New("managedkeys: BYOK license is read-only; generate and rotate are paused"))
		}
	}
	stored, err := h.operation(ctx, message.TenantID, command.OperationID)
	if err != nil {
		return true, fmt.Errorf("managedkeys: load outbox command identity: %w", err)
	}
	if stored.OutboxID != message.ID || !managedKeyCommandMatches(stored, command, true) {
		return true, errors.New("managedkeys: outbox payload does not match its durable operation")
	}
	switch stored.Status {
	case "completed":
		// The completion event committed but the worker crashed before ACK. The
		// projected result is authoritative; acknowledge without another provider
		// call, even if the isolated signer also has its own replay journal.
		return true, nil
	case "failed":
		return true, errors.New("managedkeys: refusing signer call for failed durable operation")
	case "queued":
		// The only state allowed to cross the isolated signer boundary.
	default:
		return true, fmt.Errorf("managedkeys: outbox command has invalid durable status %q", stored.Status)
	}
	if h.signer == nil {
		return true, errors.New("managedkeys: isolated signer managed-key RPC is unavailable")
	}
	signerCommand := isolatedManagedKeyCommand(message, command)
	result, err := h.signer.ManageKey(ctx, signerCommand)
	if status.Code(err) == codes.DeadlineExceeded && ctx.Err() == nil && !azureProofCommand(command) {
		// A per-call deadline does not tell us whether the provider acted.
		// The isolated signer journals this exact operation ID before invoking
		// its provider and reconciles a replay; never mint a fresh command.
		pause := time.NewTimer(time.Second)
		defer pause.Stop()
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-pause.C:
		}
		result, err = h.signer.ManageKey(ctx, signerCommand)
	}
	if until, paused := signing.ManagedKeyProofResumeAt(err); paused {
		if status.Code(err) == codes.ResourceExhausted {
			return true, orchestrator.DeferDeliveryUntil(err, until)
		}
		return true, orchestrator.RetryNoSoonerThan(err, time.Until(until))
	}
	if err != nil {
		return true, err
	}
	return h.completeDelivery(ctx, message, command, result)
}

func azureProofCommand(command projections.ManagedKeyCommand) bool {
	return normalizeProvider(command.Provider) == "azure-key-vault" && (command.Action == "generate" || command.Action == "rotate")
}

func isolatedManagedKeyCommand(message orchestrator.Message, command projections.ManagedKeyCommand) signing.ManagedKeyCommand {
	return signing.ManagedKeyCommand{
		TenantID: message.TenantID, Provider: command.Provider, OperationID: command.OperationID,
		Action: signing.ManagedKeyAction(command.Action), KeyID: command.KeyID,
		Algorithm: crypto.Algorithm(command.Algorithm),
	}
}

func (h *durableOutboxHandler) completeDelivery(ctx context.Context, message orchestrator.Message, command projections.ManagedKeyCommand, result signing.ManagedKeyResult) (bool, error) {
	if result.Provider != command.Provider || result.KeyID == "" || result.Algorithm != crypto.Algorithm(command.Algorithm) || len(result.PublicDER) == 0 {
		return true, errors.New("managedkeys: signer returned a result that does not match the durable command")
	}
	if (command.Action == "revoke" || command.Action == "zeroize" || command.Action == "verify_custody") && result.KeyID != command.KeyID {
		return true, errors.New("managedkeys: signer returned a different key for a key-bound command")
	}
	payload, err := json.Marshal(projections.ManagedKeyCommandCompleted{
		ManagedKeyCommand: command, ResultKeyID: result.KeyID,
		PublicDER: result.PublicDER, State: result.State,
		// A168-L3: the provider's own dates for the key, as the signer read them.
		ProviderCreatedAt: providerDate(result.ProviderCreatedAt), ProviderDeletionAt: providerDate(result.ProviderDeletionAt),
	})
	if err != nil {
		return true, err
	}
	schemaVersion := events.DefaultSchemaVersion
	if command.Approval != nil {
		schemaVersion = projections.ManagedKeyApprovalEventSchemaVersion
		// A queued v2 cloud command can finish after this upgrade. Its approved
		// zeroized target is immutable; retain the v2 envelope while reporting
		// the signer's honest deletion_pending provider result.
		if command.Action == "zeroize" && command.ToState == "zeroized" &&
			managedkeystate.ZeroizeOutcome(command.Provider) == managedkeystate.DeletionPending {
			schemaVersion = projections.ManagedKeyApprovalLegacySchemaVersion
		}
	}
	event, err := h.log.Append(ctx, events.Event{
		Type: projections.EventManagedKeyCommandCompleted, TenantID: message.TenantID,
		SchemaVersion: schemaVersion, Data: payload,
	})
	if err != nil {
		return true, err
	}
	if err := projections.New(h.store).Apply(ctx, event); err != nil {
		return true, err
	}
	return true, nil
}

// providerDate is a provider date for an event payload: absent when the
// provider reported none.
func providerDate(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}
