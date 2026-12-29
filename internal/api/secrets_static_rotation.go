// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/servicedependents"
	"trstctl.com/trstctl/internal/store"
)

// Static-provider rotation (A14/A15).
//
// A static rotation replaces a long-lived provider credential that an
// application secret publishes: it mints the successor at the provider, writes
// it as the next secret version, proves it works, and only then retires the
// predecessor. The HTTP request commits one durable command (an immutable
// queued event, its projected row and one outbox intent) and returns queued
// evidence; the secret-integrations outbox drives the phases through
// AdvanceStaticSecretRotation, so every provider effect happens in a bounded
// worker and a crash resumes from the persisted phase (AN-5/AN-6). The staged
// credential and the predecessor value are tenant-sealed between phases (AN-8).

const (
	staticRotationSurface                   = "static-rotation"
	staticRotationProviderUnavailableDetail = "static rotation is not configured for this provider: set allow_static_rotation on a postgresql, mysql or aws-iam dynamic-secret provider whose allowed_roles lists the secret name"
	staticRotationInFlightDetail            = "a static rotation for this secret is still in flight"
	staticRotationVersionMovedDetail        = "secret version changed before cutover; nothing was published"
	staticRotationVerifyFailedDetail        = "verification failed; predecessor restored"
	staticRotationUnpublishedVerifyDetail   = "verification failed before the new value was published; nothing was published and the successor is revoked"
	staticRotationUnpublishedRevokeDetail   = "verification failed before the new value was published; nothing was published, and the successor could not be revoked: revoke it at the provider"
	staticRotationVerifyFailedRevokeDetail  = "verification failed; predecessor restored; successor revocation pending"
	staticRotationRestoreFailedDetail       = "verification failed and the predecessor could not be restored"
	staticRotationRetryExhaustedDetail      = "external delivery exhausted its retry budget"
	staticRotationReviewDeniedDetail        = "a reviewer denied this rotation; nothing was changed"
	staticRotationReviewExpiredDetail       = "nobody approved this rotation in time; nothing was changed"
	staticRotationReviewEndedDetail         = "the review of this rotation was withdrawn or replaced; nothing was changed"
	staticRotationRetireExhaustedDetail     = "successor is live; predecessor retirement exhausted its retry budget"
	staticRotationUnresolvedDetail          = "the previous static rotation could not restore its predecessor; resolve that command before scheduling another"
	staticRotationTwoUserOldRefDetail       = "a two-user rotation's old_ref must name the account its consumers use now: %s or %s"
	staticRotationUnboundOldRefDetail       = "old_ref must name this secret's live credential or a principal owned by this provider role"
	// staticRotationVerifyAttempts is how many worker attempts a failing
	// verification gets before the command rolls back: a transient provider
	// outage should not undo a good cutover on its first flap.
	staticRotationVerifyAttempts = 3
	// staticRotationNoPredecessor lets a first rotation skip retirement when
	// the credential being replaced was never minted through trstctl.
	staticRotationNoPredecessor = "none"
)

func isStaticSecretRotation(provider string) bool {
	provider = strings.TrimSpace(provider)
	return provider != "" && !isConnectorSecretRotation(provider) && !strings.HasPrefix(provider, secretDynamicLeaseRotationPrefix)
}

// staticRotationProvider resolves a tenant's configured provider that may mint
// and verify static credentials for role. Anything else fails closed with the
// same 503 the route always used for unavailable provider modes.
func (a *API) staticRotationProvider(tenantID, providerID, role string) (dynsecret.Provider, dynsecret.StaticRotationProvider, error) {
	if a.secrets == nil {
		return nil, nil, errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
	}
	for _, p := range a.secrets.dynamicProviders(tenantID) {
		if p == nil || p.Name() != providerID {
			continue
		}
		sp, ok := p.(dynsecret.StaticRotationProvider)
		if !ok || !sp.AllowsStaticRotation(role) {
			return nil, nil, errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
		}
		return p, sp, nil
	}
	return nil, nil, errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
}

// staticRotationTwoUserAccounts returns role's account pair when its provider
// rotates it between two fixed accounts (A240).
func staticRotationTwoUserAccounts(provider dynsecret.Provider, role string) ([2]string, bool) {
	twoUser, ok := provider.(dynsecret.TwoUserRotationProvider)
	if !ok {
		return [2]string{}, false
	}
	return twoUser.RotationAccounts(role)
}

// staticRotationRolePredecessor checks references the provider can bind using
// local configuration. A two-user role always requires one of its two accounts.
func staticRotationRolePredecessor(provider dynsecret.Provider, role, oldRef string) (bool, error) {
	pair, ok := staticRotationTwoUserAccounts(provider, role)
	if ok {
		if oldRef != pair[0] && oldRef != pair[1] {
			return false, errStatus(http.StatusBadRequest, fmt.Sprintf(staticRotationTwoUserOldRefDetail, pair[0], pair[1]))
		}
		return true, nil
	}
	if oldRef == staticRotationNoPredecessor {
		return true, nil
	}
	if owner, ok := provider.(dynsecret.StaticRotationReferenceOwner); ok {
		owned, fixedPrincipal := owner.OwnsStaticRotationReference(role, oldRef)
		if fixedPrincipal && !owned {
			return false, errStatus(http.StatusConflict, staticRotationUnboundOldRefDetail)
		}
		return owned, nil
	}
	return false, nil
}

func staticRotationAAD(tenantID, commandID, part string) []byte {
	return []byte(tenantID + "/" + staticRotationSurface + "/" + commandID + "/" + part)
}

func staticRotationEventID(cmd store.SecretStaticRotationCommand, phase string) string {
	// Each later try of a retirement ends with events of its own.
	if cmd.RetireAttempt > 0 && (phase == store.SecretStaticRotationCompleted || phase == store.SecretStaticRotationRetirePending) {
		phase += "#" + strconv.Itoa(cmd.RetireAttempt)
	}
	return applicationSecretMutationEventID(cmd.TenantID, cmd.TenantEpoch, cmd.Key, "static-rotation:"+phase, cmd.ID)
}

// queueStaticSecretRotation commits the durable command for one request. The
// command id is deterministic from the tenant epoch, secret and Idempotency-Key
// digest, so a retried request finds its own command; a different request
// binding under the same key is a conflict, never a second rotation.
func (a *API) queueStaticSecretRotation(ctx context.Context, tenantID, idempotencyKey, requestBinding, scheduleID string, req secretRotationRequest) (store.SecretStaticRotationCommand, error) {
	provider, _, err := a.staticRotationProvider(tenantID, req.Provider, req.Key)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	if _, prepared := provider.(dynsecret.PreparedStaticRotationProvider); !prepared || staticRotationPhase(provider, req.Key) != dynsecret.RotationSinglePhase {
		return a.queueStaticSecretRotationUnderCatalog(ctx, tenantID, idempotencyKey, requestBinding, scheduleID, req)
	}
	var command store.SecretStaticRotationCommand
	err = a.store.WithPAMCatalogLock(ctx, tenantID, func() error {
		var e error
		command, e = a.queueStaticSecretRotationUnderCatalog(ctx, tenantID, idempotencyKey, requestBinding, scheduleID, req)
		return e
	})
	return command, err
}
func (a *API) queueStaticSecretRotationUnderCatalog(
	ctx context.Context,
	tenantID, idempotencyKey, requestBinding, scheduleID string,
	req secretRotationRequest,
) (store.SecretStaticRotationCommand, error) {
	provider, _, err := a.staticRotationProvider(tenantID, req.Provider, req.Key)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	if err := validateStaticRotationRetirement(req.Consumers, req.RetireAfterSeconds); err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	if err := checkStaticRotationPhase(provider, req.Key, req.AcknowledgeSinglePhase); err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	approvedBy := ""
	if len(req.Consumers) > 0 || req.RetireAfterSeconds > 0 {
		if approvedBy, err = requestPrincipalSubject(ctx); err != nil {
			return store.SecretStaticRotationCommand{}, err
		}
	}
	epoch, err := a.applicationSecretTenantEpoch(ctx, tenantID)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	key := []byte(idempotencyKey)
	keyDigest := crypto.SHA256Hex(key)
	secret.Wipe(key)
	id := applicationSecretMutationEventID(tenantID, epoch, req.Key, "static-rotate", keyDigest)
	existing, err := a.store.GetSecretStaticRotationCommand(ctx, tenantID, id)
	switch {
	case err == nil:
		if !crypto.ConstantTimeEqual([]byte(existing.RequestBinding), []byte(requestBinding)) {
			return store.SecretStaticRotationCommand{}, fmt.Errorf("%w: static rotation command binding differs", store.ErrIdempotencyConflict)
		}
		return existing, nil
	case !errors.Is(err, store.ErrSecretStaticRotationCommandNotFound):
		return store.SecretStaticRotationCommand{}, err
	}
	if recovered, found, err := a.recoverStaticRotationQueueSource(ctx, tenantID, epoch, id, keyDigest, requestBinding, scheduleID, req); err != nil || found {
		return recovered, err
	}
	if _, prepared := provider.(dynsecret.PreparedStaticRotationProvider); prepared && staticRotationPhase(provider, req.Key) == dynsecret.RotationSinglePhase {
		account, selected, e := a.store.SelectedServiceDependentAccount(ctx, tenantID, req.Provider, req.OldRef)
		if e != nil {
			return store.SecretStaticRotationCommand{}, e
		}
		if selected {
			return store.SecretStaticRotationCommand{}, errStatus(http.StatusConflict, "this AD account has selected native dependents; review and queue its complete rotation at /api/v1/access/discovery/accounts/"+account.AccountID+"/dependents/rotations")
		}
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, tenantID, req.Key)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	if err := checkReviewedRotation(ctx, tenantID, current.ID, current.Version); err != nil {
		return store.SecretStaticRotationCommand{}, err
	}

	if latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, tenantID, req.Key); err != nil {
		return store.SecretStaticRotationCommand{}, err
	} else if found && !latest.Terminal() {
		return store.SecretStaticRotationCommand{}, errStatus(http.StatusConflict, staticRotationInFlightDetail)
	}
	receiverAuthority, err := resolveStaticRotationReceiverAuthority(ctx, provider)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	if err := a.refuseForgottenStaticPredecessor(ctx, tenantID, current, provider, req.OldRef, receiverAuthority); err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	oldRef, err := a.admitStaticRotationPredecessor(ctx, tenantID, epoch, current, provider, req.OldRef, receiverAuthority)
	if err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	providerBinding := ""
	if prepared, ok := provider.(dynsecret.PreparedStaticRotationProvider); ok && staticRotationPhase(provider, req.Key) == dynsecret.RotationSinglePhase {
		providerBinding = prepared.StaticRotationBinding(req.Key)
		if len(providerBinding) != 64 {
			return store.SecretStaticRotationCommand{}, errors.New("api: native static preparation has no provider binding")
		}
	}
	payload := projections.SecretStaticRotationQueued{
		ID: id, TenantEpoch: epoch, Provider: req.Provider, Key: req.Key, OldRef: oldRef, ProviderBinding: providerBinding,
		ExpectedVersion: current.Version, IdempotencyKeyDigest: keyDigest, RequestBinding: requestBinding,
		ScheduleID: scheduleID, Consumers: req.Consumers, RetireAfterSeconds: req.RetireAfterSeconds, RetireApprovedBy: approvedBy,
		SinglePhaseAcknowledged: req.AcknowledgeSinglePhase && staticRotationPhase(provider, req.Key) == dynsecret.RotationSinglePhase,
		ReviewedAs:              rotationReviewedAs(ctx),
	}
	var eventPayload any = payload
	// Prepared native rotation agents bind the original queue envelope and its
	// native provider binding before redeeming staged material.
	switch kind := dynsecret.HostedReferenceProviderType(provider); {
	case providerBinding != "":
	case kind != "":
		eventPayload = projections.SecretStaticRotationReferenceQueued{
			SecretStaticRotationQueued: payload, ReferenceProviderType: kind,
		}
	default:
		eventPayload = projections.SecretStaticRotationBoundQueued{
			SecretStaticRotationQueued: payload,
			ProviderAuthority:          staticRotationAuthority(provider, req.Key),
			ReceiverAuthority:          receiverAuthority,
			SecretCreatedAt:            current.CreatedAt,
			SecretUpdatedAt:            current.UpdatedAt,
		}
	}
	if err := a.appendAndProjectStaticRotation(ctx, tenantID, id, projections.EventSecretStaticRotationQueued, eventPayload); err != nil {
		return store.SecretStaticRotationCommand{}, err
	}
	return a.store.GetSecretStaticRotationCommand(ctx, tenantID, id)
}

// appendAndProjectStaticRotation appends one deterministic-id event and
// projects it. A replay of the same id lands on an idempotent projection.
func (a *API) appendAndProjectStaticRotation(ctx context.Context, tenantID, eventID, eventType string, payload any) error {
	if a.log == nil || a.store == nil {
		return errors.New("api: event-sourced static rotation is unavailable")
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer secret.Wipe(raw)
	schemaVersion := 1
	eventTime := time.Now().UTC()
	switch source := payload.(type) {
	case projections.SecretStaticRotationAdvanced:
		if source.WindowsLocalIntent != nil {
			schemaVersion = 2
			eventTime = eventTime.Truncate(time.Microsecond)
		}
	case projections.SecretStaticRotationReferenceQueued:
		schemaVersion = projections.SecretStaticRotationReferenceQueueSchemaVersion
	case projections.SecretStaticRotationBoundQueued:
		schemaVersion = projections.SecretStaticRotationBoundQueueSchemaVersion
	case projections.SecretStaticRotationHostedStaged:
		schemaVersion = projections.SecretStaticRotationHostedStageSchemaVersion
	}
	ev := events.Event{ID: eventID, Type: eventType, TenantID: tenantID, Time: eventTime, SchemaVersion: schemaVersion, Data: raw}
	if actor, ok := events.ActorFromContext(ctx); ok {
		ev.Actor = &actor
	}
	canonical, err := a.log.Append(ctx, ev)
	if err != nil {
		return err
	}
	return a.eventProjector().Apply(ctx, canonical)
}

func (a *API) advanceStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, adv projections.SecretStaticRotationAdvanced) error {
	adv.ID = cmd.ID
	adv.TenantEpoch = cmd.TenantEpoch
	adv.FromPhase = cmd.Phase
	adv.RetireAttempt = cmd.RetireAttempt
	return a.appendAndProjectStaticRotation(ctx, cmd.TenantID, staticRotationEventID(cmd, adv.Phase), projections.EventSecretStaticRotationAdvanced, adv)
}

// staticRotationOrigin is what the queued command says about who asked for it.
type staticRotationOrigin struct {
	requester  string // a person, or the schedule's own authority
	provider   string
	reviewedAs string // SecretStaticRotationQueued.ReviewedAs, or the check-out that relies on it
	adopted    bool   // the check-out came after the rotation was queued
}

type staticRotationOriginKey struct{}

func staticRotationOriginFrom(ctx context.Context) staticRotationOrigin {
	origin, _ := ctx.Value(staticRotationOriginKey{}).(staticRotationOrigin)
	return origin
}

// withStaticRotationOrigin remembers who queued the command. The review of the
// change is then asked for in that name, so it goes to someone else. Without a
// review there is nothing to ask and the context stays as it is.
func (a *API) withStaticRotationOrigin(ctx context.Context, tenantID, commandID string) (context.Context, error) {
	if !a.gate.RequireApproval || a.log == nil {
		return ctx, nil
	}
	event, found, err := a.log.EventByID(ctx, commandID)
	if err != nil {
		return ctx, err
	}
	if !found || event.TenantID != tenantID || event.Type != projections.EventSecretStaticRotationQueued {
		return ctx, nil
	}
	var queued projections.SecretStaticRotationQueued
	if err := json.Unmarshal(event.Data, &queued); err != nil {
		return ctx, err
	}
	origin := staticRotationOrigin{provider: queued.Provider, reviewedAs: queued.ReviewedAs}
	if event.Actor != nil {
		origin.requester = event.Actor.Subject
	}
	if origin.reviewedAs == "" {
		// A check-out that ended meanwhile relies on this rotation to retire the password it
		// showed. That access had its own review, and its end waits for nobody.
		ends, err := a.store.CheckoutEndsWithRotation(ctx, tenantID, commandID)
		if err != nil {
			return ctx, err
		}
		if ends {
			origin.reviewedAs, origin.adopted = "pam-checkout", true
		}
	}
	return context.WithValue(ctx, staticRotationOriginKey{}, origin), nil
}

// asStaticRotationRequester acts, for one step, as the subject that queued the
// command.
func asStaticRotationRequester(ctx context.Context, tenantID string) context.Context {
	subject := staticRotationOriginFrom(ctx).requester
	if subject == "" {
		return ctx
	}
	ctx = context.WithValue(ctx, principalCtxKey, authz.Principal{TenantID: tenantID, Subject: subject})
	return events.ContextWithActor(ctx, events.Actor{Subject: subject})
}

type rotationReviewedAsKey struct{}

// withRotationReviewedAs marks the rotations queued under ctx as the end of an
// access that has its own review (SecretStaticRotationQueued.ReviewedAs).
func withRotationReviewedAs(ctx context.Context, what string) context.Context {
	return context.WithValue(ctx, rotationReviewedAsKey{}, what)
}

func rotationReviewedAs(ctx context.Context) string {
	what, _ := ctx.Value(rotationReviewedAsKey{}).(string)
	return what
}

// reviewStaticRotation asks for the one review of a rotation, before its first
// effect at the target. A provider with a single phase ends the old credential
// when it makes the new one: a review that came only before the publication
// would leave every reader of the secret with a credential that no longer works
// for as long as nobody decides. The approval names the command and is used up
// by the publication of the new version.
func (a *API) reviewStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand) error {
	origin := staticRotationOriginFrom(ctx)
	if !a.gate.RequireApproval || origin.reviewedAs != "" && !origin.adopted {
		return nil
	}
	if origin.adopted {
		return a.endAdoptedRotationReview(ctx, cmd, origin.requester)
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, cmd.TenantID, cmd.Key)
	if err != nil {
		return err
	}
	if current.Version != cmd.ExpectedVersion {
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: staticRotationVersionMovedDetail})
	}
	change, err := a.staticRotationPublication(cmd, "cutover", cmd.ExpectedVersion)
	if err != nil {
		return err
	}
	change.Sealed = []byte("no value yet") // an approval never covers the value, only the command
	_, err = a.authorizeRequiredApplicationSecretMutation(asStaticRotationRequester(ctx, cmd.TenantID), cmd.TenantID, change)
	if !errors.Is(err, errTerminalApplicationSecretApproval) {
		return err
	}
	detail := staticRotationReviewEndedDetail
	var refusal *apiError
	if errors.As(err, &refusal) {
		switch refusal.ext["approval_status"] {
		case ApprovalDispositionDenied:
			detail = staticRotationReviewDeniedDetail
		case ApprovalDispositionExpired:
			detail = staticRotationReviewExpiredDetail
		}
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: detail})
}

// endAdoptedRotationReview takes the review of a rotation out of the queue that the rotation
// no longer waits for, because a check-out relies on it.
func (a *API) endAdoptedRotationReview(ctx context.Context, cmd store.SecretStaticRotationCommand, requester string) error {
	change, err := a.staticRotationPublication(cmd, "cutover", cmd.ExpectedVersion)
	if err != nil {
		return err
	}
	change.Sealed = []byte("no value yet")
	_, result, _, err := projections.ApplicationSecretApprovalBinding(change) // names the exact command
	if err != nil {
		return err
	}
	open, err := a.store.ListOpenOperationApprovalsRequestedBy(ctx, cmd.TenantID, requester, 500)
	if err != nil {
		return err
	}
	for _, request := range open {
		if request.ResourceID == secretApprovalResource(cmd.Key) && request.Action == change.Action && request.ToState == result {
			if err := a.orch.SupersedeOperationApproval(ctx, cmd.TenantID, request.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// staticRotationReviewRecheck is how long a rotation waits before it looks again
// whether its review is decided.
const staticRotationReviewRecheck = 10 * time.Second

// AdvanceStaticSecretRotation runs every remaining phase of one command. It is
// the secret-integrations outbox's handler for the command's single outbox
// row: a nil return means the command is terminal; an error leaves it at its
// persisted phase for the outbox to retry with backoff. attempt is the outbox
// delivery attempt, used only to give a failing verification a few tries
// before the command rolls back.
func (a *API) AdvanceStaticSecretRotation(ctx context.Context, tenantID, commandID string, attempt int) error {
	ctx = withDependentManifestAttempt(ctx)
	if a.secrets == nil {
		return errors.New("api: secrets are disabled")
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: "static-rotation:" + commandID, Roles: []string{"worker"}})
	ctx, err := a.withStaticRotationOrigin(ctx, tenantID, commandID)
	if err != nil {
		return err
	}
	for {
		cmd, err := a.store.GetSecretStaticRotationCommand(ctx, tenantID, commandID)
		if err != nil {
			return err
		}
		if err := a.validateDependentCommandSource(ctx, cmd); err != nil {
			return err
		}
		if cmd.Phase == store.SecretStaticRotationRollbackFailed && !isDynamicLeaseRotation(cmd.Provider) {
			return a.settleFailedStaticRotationRollback(ctx, cmd)
		}
		if cmd.Terminal() {
			return nil
		}
		if cmd.CloudChangeID != "" && cmd.Phase != store.SecretStaticRotationVerified {
			if _, err := a.cloudReplacementStageParent(ctx, cmd); err != nil {
				if cleanupErr := a.failDynamicLeaseRotation(ctx, cmd); cleanupErr != nil {
					return cleanupErr
				}
				continue
			}
		}
		if isDynamicLeaseRotation(cmd.Provider) {
			if err := a.stepDynamicLeaseRotation(ctx, cmd, attempt); err != nil {
				return err
			}
			continue
		}
		if recovered, err := a.recoverFailedStaticRotationRollback(ctx, cmd); err != nil {
			return err
		} else if recovered {
			continue
		}
		provider, verifier, receiverAuthority, err := a.staticRotationCommandProvider(ctx, cmd)
		if err != nil {
			return err
		}
		if receiverAuthority != "" {
			ctx = dynsecret.WithStaticRotationReceiverAuthority(ctx, receiverAuthority)
		}
		if cmd.ProviderBinding != "" {
			if _, err := boundStaticPreparation(provider, cmd); err != nil {
				return err
			}
		}
		if cmd.Phase == store.SecretStaticRotationPrepared || cmd.Phase == store.SecretStaticRotationStaged {
			// A prior cleanup can have selected rollback before vault cutover.
			// Its reservation or publication takes precedence over forward work.
			rollback, err := a.staticRotationPublicationState(ctx, cmd, "rollback")
			if err != nil {
				return err
			}
			if rollback.committed || rollback.pending {
				if err := a.rollbackStaticRotation(ctx, cmd, provider); err != nil {
					return err
				}
				continue
			}
		}
		switch cmd.Phase {
		case store.SecretStaticRotationQueued:
			if err = a.reviewStaticRotation(ctx, cmd); err != nil {
				break
			}
			if current, e := a.store.GetSecretStaticRotationCommand(ctx, cmd.TenantID, cmd.ID); e != nil {
				return e
			} else if current.Phase != cmd.Phase {
				continue
			}
			if cmd.ProviderBinding != "" {
				err = a.prepareStaticNativeRotation(ctx, cmd, provider)
			} else {
				err = a.stageStaticRotation(ctx, cmd, provider)
			}
		case store.SecretStaticRotationPrepared:
			if cmd.DependentChangeID != "" {
				if err := a.beforeDependentDirectoryApply(ctx, cmd, provider); err != nil {
					return err
				}
				current, err := a.store.GetSecretStaticRotationCommand(ctx, cmd.TenantID, cmd.ID)
				if err != nil {
					return err
				}
				if current.Phase != cmd.Phase {
					continue
				}
			}
			err = a.stagePreparedStaticRotation(ctx, cmd, provider)
		case store.SecretStaticRotationStaged:
			if cmd.DependentChangeID != "" {
				if err := a.beforeDependentVaultCutover(ctx, cmd, provider); err != nil {
					return err
				}
				current, err := a.store.GetSecretStaticRotationCommand(ctx, cmd.TenantID, cmd.ID)
				if err != nil {
					return err
				}
				if current.Phase != cmd.Phase {
					continue
				}
			}
			if cmd.ProviderBinding != "" {
				err = a.cutoverPreparedStaticRotation(ctx, cmd, provider)
				if cmd.DependentChangeID != "" && errors.Is(err, errStaticRotationVersionMoved) {
					parent, e := a.dependentRotationParent(ctx, cmd)
					if e != nil {
						return e
					}
					if e = a.selectDependentInverse(ctx, parent, "vault_version_changed"); e != nil {
						return e
					}
					err = a.rollbackStaticRotation(ctx, cmd, provider)
				}

			} else {
				err = a.cutoverStaticRotation(ctx, cmd, provider, verifier, attempt)
			}
		case store.SecretStaticRotationCutover:
			err = a.verifyStaticRotation(ctx, cmd, provider, verifier, attempt)
		case store.SecretStaticRotationVerified:
			err = a.retireStaticRotation(ctx, cmd, provider)
		default:
			return fmt.Errorf("api: static rotation command %s has unknown phase %q", cmd.ID, cmd.Phase)
		}
		if errors.Is(err, errPendingApplicationSecretApproval) {
			// The review exists and waits for a second person. Waiting spends no
			// attempt, and the command names the wait.
			return orchestrator.DeferDeliveryUntil(&staticRotationCauseError{class: store.StaticRotationClassAwaitingApproval, err: err},
				time.Now().Add(staticRotationReviewRecheck))
		}
		if errors.Is(err, store.ErrApplicationSecretMutationInFlight) {
			// Another change of this secret holds it while it waits for its review. This
			// rotation waits too, without spending an attempt, and goes on when that change
			// is done; if that change moved the secret, the rotation then says so.
			return orchestrator.DeferDeliveryUntil(err, time.Now().Add(staticRotationReviewRecheck))
		}
		if err != nil {
			return err
		}
	}
}

// FailStaticSecretRotation is the outbox's terminal-failure hook: the retry
// budget is spent, so the command ends in the safest truthful state for its
// phase. Nothing published yet fails outright; a published but unverified
// successor rolls back; a verified successor stays live with retirement
// pending for the operator.
func (a *API) FailStaticSecretRotation(ctx context.Context, tenantID, commandID string) error {
	if a.secrets == nil {
		return errors.New("api: secrets are disabled")
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: "static-rotation:" + commandID, Roles: []string{"worker"}})
	ctx, err := a.withStaticRotationOrigin(ctx, tenantID, commandID)
	if err != nil {
		return err
	}
	cmd, err := a.store.GetSecretStaticRotationCommand(ctx, tenantID, commandID)
	if err != nil {
		return err
	}
	if err := a.validateDependentCommandSource(ctx, cmd); err != nil {
		return err
	}
	if cmd.Phase == store.SecretStaticRotationRollbackFailed && !isDynamicLeaseRotation(cmd.Provider) {
		return a.settleFailedStaticRotationRollback(ctx, cmd)
	}
	if cmd.Terminal() {
		return nil
	}
	if isDynamicLeaseRotation(cmd.Provider) {
		return a.failDynamicLeaseRotation(ctx, cmd)
	}
	if recovered, err := a.recoverFailedStaticRotationRollback(ctx, cmd); err != nil {
		return err
	} else if recovered {
		return a.settleFailedStaticRotationRollback(ctx, cmd)
	}
	provider, _, receiverAuthority, providerErr := a.staticRotationCommandProvider(ctx, cmd)
	if receiverAuthority != "" {
		ctx = dynsecret.WithStaticRotationReceiverAuthority(ctx, receiverAuthority)
	}
	switch cmd.Phase {
	case store.SecretStaticRotationQueued:
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: staticRotationRetryExhaustedDetail})
	case store.SecretStaticRotationPrepared:
		if providerErr != nil {
			return providerErr
		}
		return a.rollbackStaticRotation(ctx, cmd, provider)
	case store.SecretStaticRotationStaged:
		rollback, err := a.staticRotationPublicationState(ctx, cmd, "rollback")
		if err != nil {
			return err
		}
		if rollback.committed || rollback.pending {
			if providerErr != nil {
				return providerErr
			}
			return a.rollbackStaticRotation(ctx, cmd, provider)
		}
		recovered, err := a.recoverPublishedStaticRotationCutover(ctx, cmd, true)
		if err != nil {
			return err
		}
		if recovered || cmd.ProviderBinding != "" {
			if providerErr != nil {
				return providerErr
			}
			if recovered {
				cmd, err = a.store.GetSecretStaticRotationCommand(ctx, cmd.TenantID, cmd.ID)
				if err != nil {
					return err
				}
			}
			return a.rollbackStaticRotation(ctx, cmd, provider)
		}
		if providerErr == nil && cmd.NewRef != "" {
			_ = a.revokeStaticRotationReference(ctx, cmd, provider, false) // best effort: the successor was never published
		}
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: staticRotationRetryExhaustedDetail})
	case store.SecretStaticRotationCutover:
		if providerErr != nil {
			return providerErr
		}
		return a.rollbackStaticRotation(ctx, cmd, provider)
	case store.SecretStaticRotationVerified:
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationRetirePending, Error: staticRotationRetireExhaustedDetail})
	}
	return nil
}

// stageStaticRotation mints the successor. LeaseID pins the provider-side
// identity to the command, so a retry after a crash between the provider call
// and the staged event replaces the same principal instead of leaking one. A
// two-user role stages the account its predecessor does not name instead.
func (a *API) stageStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, provider dynsecret.Provider) error {
	kind := dynsecret.HostedReferenceProviderType(provider)
	var predecessor string
	if kind == "" {
		// The staged event carries a fresh seal; a retry after a cut-off append
		// must follow it instead of minting and sealing a second successor.
		if found, err := a.recoverStaticRotationAdvance(ctx, cmd, store.SecretStaticRotationStaged); err != nil || found {
			return err
		}
		var err error
		predecessor, err = a.authorizeStaticRotationReference(ctx, cmd, provider, true)
		if err != nil {
			return err
		}
	} else if found, err := a.recoverHostedStaticStage(ctx, cmd, kind); err != nil || found {
		return err
	}
	cred, err := provider.Generate(ctx, dynsecret.GenerateRequest{Role: cmd.Key, LeaseID: cmd.ID, Static: true, Predecessor: predecessor, TenantEpoch: cmd.TenantEpoch})
	if err != nil {
		return fmt.Errorf("api: static rotation stage: %w", withStaticRotationCause(err))
	}
	defer secret.Wipe(cred.Secret)
	if cred.BackendRef == "" || len(cred.Secret) == 0 {
		return errors.New("api: static rotation stage: provider returned no credential")
	}
	if err := dynsecret.ValidateIssuedHostedReference(provider, cmd.Key, cred.BackendRef, cred.Secret); err != nil {
		return err
	}
	sealed, err := a.secrets.seal(ctx, cmd.TenantID, cred.Secret, staticRotationAAD(cmd.TenantID, cmd.ID, "new"))
	if err != nil {
		return err
	}
	if kind != "" {
		return a.appendAndProjectStaticRotation(ctx, cmd.TenantID, staticRotationEventID(cmd, store.SecretStaticRotationStaged),
			projections.EventSecretStaticRotationAdvanced, projections.SecretStaticRotationHostedStaged{
				ID: cmd.ID, TenantEpoch: cmd.TenantEpoch, FromPhase: cmd.Phase, Phase: store.SecretStaticRotationStaged,
				ProviderType: kind, NewRef: cred.BackendRef, SealedNew: sealed,
			})
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{
		Phase: store.SecretStaticRotationStaged, ProviderType: cred.Metadata["provider_type"],
		NewRef: cred.BackendRef, SealedNew: sealed,
	})
}

// cutoverStaticRotation publishes the successor as the next secret version and
// keeps the predecessor value sealed for a possible rollback. A provider with
// two phases keeps the predecessor valid while the successor is staged, so the
// successor is proved before it is published: readers never see a value that
// does not work.
func (a *API) cutoverStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, provider dynsecret.Provider, verifier dynsecret.StaticRotationProvider, attempt int) error {
	if recovered, err := a.recoverPublishedStaticRotationCutover(ctx, cmd, false); err != nil || recovered {
		return err
	}
	value, err := a.secrets.open(ctx, cmd.TenantID, cmd.SealedNew, staticRotationAAD(cmd.TenantID, cmd.ID, "new"))
	if err != nil {
		return err
	}
	defer secret.Wipe(value)
	if staticRotationPhase(provider, cmd.Key) == dynsecret.RotationTwoPhase && verifier != nil {
		if _, verifyErr := verifier.VerifyStaticCredential(ctx, cmd.NewRef, value); verifyErr != nil {
			if attempt < staticRotationVerifyAttempts {
				return fmt.Errorf("api: static rotation verify before publishing (attempt %d): %w", attempt, withStaticRotationCause(verifyErr))
			}
			detail := staticRotationUnpublishedVerifyDetail
			if revokeErr := a.revokeStaticRotationReference(ctx, cmd, provider, false); revokeErr != nil {
				detail = staticRotationUnpublishedRevokeDetail
			}
			return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: detail})
		}
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, cmd.TenantID, cmd.Key)
	if err != nil {
		return err
	}
	if current.Version != cmd.ExpectedVersion {
		if recovered, err := a.recoverPublishedStaticRotationCutover(ctx, cmd, true); err != nil || recovered {
			return err
		}
		// Someone else moved the secret: do not publish over their version.
		_ = a.revokeStaticRotationReference(ctx, cmd, provider, false)
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationFailed, Error: staticRotationVersionMovedDetail})
	}
	old, err := a.secrets.open(ctx, cmd.TenantID, current.Sealed, sealAAD(cmd.TenantID, cmd.Key))
	if err != nil {
		return err
	}
	sealedOld, err := a.secrets.seal(ctx, cmd.TenantID, old, staticRotationAAD(cmd.TenantID, cmd.ID, "old"))
	secret.Wipe(old)
	if err != nil {
		return err
	}
	resultVersion, err := a.writeStaticRotationSecretVersion(ctx, cmd, "cutover", value, cmd.ExpectedVersion)
	if err != nil {
		return err
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{
		Phase: store.SecretStaticRotationCutover, ResultVersion: resultVersion, SealedOld: sealedOld,
	})
}

// recoverPublishedStaticRotationCutover follows the existing phase event or
// publication receipt before any cleanup can treat the successor as unpublished.
func (a *API) recoverPublishedStaticRotationCutover(ctx context.Context, cmd store.SecretStaticRotationCommand, protectPending bool) (bool, error) {
	if found, err := a.recoverStaticRotationAdvance(ctx, cmd, store.SecretStaticRotationCutover); err != nil || found {
		return found, err
	}
	publication, err := a.staticRotationPublicationState(ctx, cmd, "cutover")
	if err != nil {
		return false, err
	}
	if !publication.committed {
		if protectPending && publication.pending {
			return false, orchestrator.DeferDelivery(errors.New("static rotation cutover publication is pending"))
		}
		return false, nil
	}
	receipt := publication.receipt
	if receipt.ResultVersion != cmd.ExpectedVersion+1 {
		return true, store.ErrIdempotencyConflict
	}
	adv := projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationCutover, ResultVersion: receipt.ResultVersion}
	if cmd.ProviderBinding != "" {
		return true, a.advanceStaticRotation(ctx, cmd, adv)
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, cmd.TenantID, cmd.Key)
	if err != nil {
		return true, err
	}
	if !staticRotationReceiptMatchesSecret(receipt, current) {
		return true, errStatus(http.StatusConflict, "the recorded cutover's publication is no longer live; review the vault and provider before recovery")
	}
	oldVersion, err := a.secrets.be.Store.GetSecretVersion(ctx, cmd.TenantID, cmd.Key, cmd.ExpectedVersion)
	if err != nil {
		return true, err
	}
	_, bound, err := a.staticRotationQueueReferenceEvidence(ctx, cmd)
	if err != nil {
		return true, err
	}
	if oldVersion.WrittenAt.Before(receipt.ResultCreatedAt) || !oldVersion.WrittenAt.Before(receipt.ResultUpdatedAt) ||
		bound != nil && !oldVersion.WrittenAt.Equal(bound.SecretUpdatedAt) {
		return true, store.ErrIdempotencyConflict
	}
	old, err := a.secrets.open(ctx, cmd.TenantID, oldVersion.Sealed, sealAAD(cmd.TenantID, cmd.Key))
	if err != nil {
		return true, err
	}
	adv.SealedOld, err = a.secrets.seal(ctx, cmd.TenantID, old, staticRotationAAD(cmd.TenantID, cmd.ID, "old"))
	secret.Wipe(old)
	if err != nil {
		return true, err
	}
	return true, a.advanceStaticRotation(ctx, cmd, adv)
}

func (a *API) verifyStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, provider dynsecret.Provider, verifier dynsecret.StaticRotationProvider, attempt int) error {
	if rollback, err := a.staticRotationPublicationState(ctx, cmd, "rollback"); err != nil {
		return err
	} else if rollback.committed || rollback.pending {
		return a.rollbackStaticRotation(ctx, cmd, provider)
	}
	// A cut-off attempt may have appended the verified event (its deadline is
	// time-derived) without projecting it: follow that event, never re-derive it.
	if found, err := a.recoverStaticRotationAdvance(ctx, cmd, store.SecretStaticRotationVerified); err != nil || found {
		return err
	}
	value, err := a.secrets.open(ctx, cmd.TenantID, cmd.SealedNew, staticRotationAAD(cmd.TenantID, cmd.ID, "new"))
	if err != nil {
		return err
	}
	valueHeld, err := secret.NewFrom(value)
	secret.Wipe(value)
	if err != nil {
		return err
	}
	defer valueHeld.Destroy()
	mode, verifyErr := "", error(nil)
	if _, host := provider.(dynsecret.PreparedHostStaticRotationProvider); host {
		verifyErr = a.verifyPreparedHostGeneration(ctx, cmd, provider, valueHeld.Bytes())
		mode = "authenticated"
	} else {
		mode, verifyErr = verifier.VerifyStaticCredential(ctx, cmd.NewRef, valueHeld.Bytes())
		verifyErr = withStaticRotationCause(verifyErr)
	}
	valueHeld.Destroy()
	if verifyErr == nil {
		if mode == "" {
			mode = "not_available"
		}
		// A240: the approved deadline runs from verification.
		notBefore := time.Now().UTC().Add(time.Duration(cmd.RetireAfterSeconds) * time.Second)
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{
			Phase: store.SecretStaticRotationVerified, VerifyMode: mode, RetireNotBefore: &notBefore,
		})
	}
	if attempt < staticRotationVerifyAttempts {
		return fmt.Errorf("api: static rotation verify (attempt %d): %w", attempt, verifyErr)
	}
	return a.rollbackStaticRotation(ctx, cmd, provider)
}

// rollbackStaticRotation restores the predecessor value as a new version and
// revokes the unverified successor. The restore is the part consumers depend
// on, so it decides the terminal state; a failed successor revocation is
// recorded, not fatal.
func (a *API) rollbackStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, provider dynsecret.Provider) error {
	if found, err := a.recoverStaticRotationAdvance(ctx, cmd, store.SecretStaticRotationRolledBack); err != nil || found {
		return err
	}
	_, hostRestore := provider.(dynsecret.PreparedHostStaticRotationProvider)
	if hostRestore && len(cmd.SealedPreparation) > 0 {
		if done, err := a.endNotAppliedHostGeneration(ctx, cmd, provider); done || err != nil {
			return err
		}
		if _, err := a.provenWindowsForward(ctx, cmd); err != nil {
			return err
		}
	}
	if cmd.DependentChangeID != "" && cmd.Phase == store.SecretStaticRotationPrepared {
		parent, err := a.dependentRotationParent(ctx, cmd)
		if err != nil {
			return err
		}
		if parent.Intent.Mode == servicedependents.Reconcile && !parent.DirectoryApplyStarted {
			return a.failUnstartedReconciliation(ctx, cmd, "reconciliation refused before native apply")
		}
	}

	if cmd.DependentChangeID != "" {
		parent, err := a.dependentRotationParent(ctx, cmd)
		if err != nil {
			return err
		}
		if err := a.selectDependentInverse(ctx, parent, "native_apply_failed"); err != nil {
			return err
		}
	}
	old, err := a.secrets.open(ctx, cmd.TenantID, cmd.SealedOld, staticRotationAAD(cmd.TenantID, cmd.ID, "old"))
	if err != nil {
		return err
	}
	held, err := secret.NewFrom(old)
	secret.Wipe(old)
	if err != nil {
		return err
	}
	defer held.Destroy()
	old = held.Bytes()
	expected := cmd.ResultVersion
	if expected == 0 && len(cmd.SealedPreparation) > 0 {
		expected = cmd.ExpectedVersion
	}
	intent, restoreErr := a.prepareStaticRotationSecretVersion(ctx, cmd, "rollback", old, expected)
	vaultConflict := cmd.DependentChangeID != "" && errors.Is(restoreErr, errStaticRotationVersionMoved)
	if restoreErr != nil && !vaultConflict {
		secret.Wipe(old)
		return a.staticRotationRollbackError(ctx, cmd, restoreErr)
	}
	restorer, nativeRestore := provider.(dynsecret.StaticCredentialRestorer)
	nativeRestore = nativeRestore && staticRotationPhase(provider, cmd.Key) == dynsecret.RotationSinglePhase
	directoryAlreadyRestored := false
	if cmd.DependentChangeID != "" {
		parent, e := a.dependentRotationParent(ctx, cmd)
		if e != nil {
			return e
		}
		directoryAlreadyRestored = parent.DirectoryRestored
	}
	if hostRestore && intent.ResultVersion == 0 {
		if err := a.restoreWindowsHostBeforePublication(ctx, cmd); err != nil {
			if errors.Is(err, errWindowsRestoreNotApplied) {
				return a.settleFailedStaticRotationRollback(ctx, cmd)
			}
			return err
		}
	} else if nativeRestore && intent.ResultVersion == 0 && !directoryAlreadyRestored {
		var err error
		if len(cmd.SealedPreparation) > 0 {
			err = a.restorePreparedNativeRotation(ctx, cmd, provider, old)
		} else {
			err = restorer.RestoreStaticCredential(ctx, cmd.Key, cmd.OldRef, old)
		}
		if err != nil {
			secret.Wipe(old)
			return a.settleFailedStaticRotationRollback(ctx, cmd)
		}
	}

	if cmd.DependentChangeID != "" {
		if err := a.dependentDirectoryRestored(ctx, cmd); err != nil {
			return err
		}
		if err := a.beforeDependentInversePublication(ctx, cmd); err != nil {
			return err
		}
	}
	if vaultConflict {
		// A foreign vault version cannot take away this operation's authority
		// to undo its own native effects. Keep that unrelated value untouched
		// and report its unresolved mismatch only after every inverse proof.
		return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationRollbackFailed, Error: "directory and dependents restored; unrelated vault version preserved; reconcile the stored password reference before another rotation"})
	}
	restored, restoreErr := a.commitStaticRotationSecretVersion(ctx, cmd, intent)
	secret.Wipe(old)
	if restoreErr != nil {
		if nativeRestore {
			return restoreErr
		} // retry the retained native result and publication receipt
		return a.staticRotationRollbackError(ctx, cmd, restoreErr)
	}
	detail := staticRotationVerifyFailedDetail
	if !nativeRestore && cmd.NewRef != "" {
		if err := a.revokeStaticRotationReference(ctx, cmd, provider, false); err != nil {
			detail = staticRotationVerifyFailedRevokeDetail
		}
	}
	if cmd.ResultVersion == 0 && nativeRestore {
		detail = "native apply could not be confirmed; predecessor restored"
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{
		Phase: store.SecretStaticRotationRolledBack, RestoredVersion: restored, Error: detail,
	})
}

func (a *API) staticRotationRollbackError(ctx context.Context, cmd store.SecretStaticRotationCommand, cause error) error {
	if orchestrator.IsDeliveryDeferred(cause) || errors.Is(cause, store.ErrDatastoreBusy) ||
		errors.Is(cause, store.ErrTenantServiceBusy) || errors.Is(cause, store.ErrResourceAdmissionBusy) ||
		errors.Is(cause, store.ErrApplicationSecretMutationInFlight) || errors.Is(cause, errPendingApplicationSecretApproval) {
		return cause
	}
	publication, err := a.staticRotationPublicationState(ctx, cmd, "rollback")
	if err != nil {
		return err
	}
	if publication.committed || publication.pending {
		return orchestrator.DeferDelivery(cause)
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationRollbackFailed, Error: staticRotationRestoreFailedDetail})
}

func (a *API) retireStaticRotation(ctx context.Context, cmd store.SecretStaticRotationCommand, provider dynsecret.Provider) error {
	if rollback, err := a.staticRotationPublicationState(ctx, cmd, "rollback"); err != nil {
		return err
	} else if rollback.committed {
		return errStatus(http.StatusConflict, "rotation rollback was already published")
	} else if rollback.pending {
		return orchestrator.DeferDelivery(errors.New("static rotation rollback publication is pending"))
	}
	if err := a.holdStaticRotationRetirement(ctx, cmd); err != nil {
		return err
	}
	if cmd.RetireAttempt > 0 {
		// Things may have changed since this try was asked for.
		var refused *apiError
		if err := a.checkStaticRetirementRetry(ctx, cmd); errors.As(err, &refused) {
			return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationRetirePending, Error: refused.detail})
		} else if err != nil {
			return err
		}
	}
	_, nativeHost := provider.(dynsecret.PreparedHostStaticRotationProvider)
	coordinatedInPlace := cmd.DependentChangeID != ""
	if coordinatedInPlace {
		parent, err := a.dependentRotationParent(ctx, cmd)
		if err != nil {
			return err
		}
		if parent.Direction != "forward" || !parent.Intent.Plan.Account.MatchesNative(cmd.Provider, cmd.OldRef) || !parent.Intent.Plan.Account.MatchesNative(cmd.Provider, cmd.NewRef) || staticRotationPhase(provider, cmd.Key) != dynsecret.RotationSinglePhase {
			return errors.New("api: coordinated retirement changed its exact in-place native account")
		}
		// The prepared two-reset protocol already retired the predecessor. Prove
		// its final native object/generation again; revoking this same account
		// would instead revoke the successor that every dependent now uses.
		if err := a.proveDependentDirectorySuccessor(ctx, cmd, provider); err != nil {
			return err
		}
	}
	if !nativeHost && !coordinatedInPlace && cmd.OldRef != staticRotationNoPredecessor {
		if err := a.revokeStaticRotationReference(ctx, cmd, provider, true); err != nil {
			return fmt.Errorf("api: static rotation retire: %w", err)
		}
	}
	if sessionRetirer, ok := provider.(dynsecret.StaticRotationSessionRetirer); ok {
		if err := sessionRetirer.RetireStaticRotationSessions(ctx, cmd.Key, cmd.NewRef); err != nil {
			return fmt.Errorf("api: static rotation retire sessions: %w", err)
		}
	}
	return a.advanceStaticRotation(ctx, cmd, projections.SecretStaticRotationAdvanced{Phase: store.SecretStaticRotationCompleted})
}

// writeStaticRotationSecretVersion publishes value as the next version of the
// command's secret through the same fenced, event-sourced application-secret
// mutation every HTTP write uses. The step name makes the idempotency key, so a
// crash after the version committed recovers the receipt instead of writing a
// second version.
func (a *API) writeStaticRotationSecretVersion(ctx context.Context, cmd store.SecretStaticRotationCommand, step string, value []byte, expectedVersion int) (int, error) {
	intent, err := a.prepareStaticRotationSecretVersion(ctx, cmd, step, value, expectedVersion)
	if err != nil {
		return 0, err
	}
	return a.commitStaticRotationSecretVersion(ctx, cmd, intent)
}

// ---- served views ---------------------------------------------------------

type secretStaticRotationView struct {
	RetirementIssue string `json:"retirement_issue,omitempty"`
	// LastFailureCause is why the last delivery attempt stopped, from a closed
	// set: target_unreachable, target_refused_sign_in or target_refused_change.
	// Attempts counts the attempts and NextAttemptAt says when the next comes.
	LastFailureCause string     `json:"last_failure_cause,omitempty"`
	Attempts         int        `json:"attempts,omitempty"`
	NextAttemptAt    *time.Time `json:"next_attempt_at,omitempty"`
	ID               string     `json:"id"`
	Provider         string     `json:"provider"`
	ProviderType     string     `json:"provider_type,omitempty"`
	Key              string     `json:"key"`
	OldRef           string     `json:"old_ref"`
	NewRef           string     `json:"new_ref"`
	Phase            string     `json:"phase"`
	Terminal         bool       `json:"terminal"`
	ExpectedVersion  int        `json:"expected_version"`
	ResultVersion    int        `json:"result_version"`
	RestoredVersion  int        `json:"restored_version"`
	VerifyMode       string     `json:"verify_mode,omitempty"`
	Error            string     `json:"error,omitempty"`
	ScheduleID       string     `json:"schedule_id,omitempty"`
	TTLSeconds       int        `json:"ttl_seconds,omitempty"`
	NewExpiresAt     *time.Time `json:"new_expires_at,omitempty"`
	// The retirement gate (A240): credential_valid is the successor's own
	// verification; consumer_adoption is the named consumers' evidence.
	Consumers          []string                      `json:"consumers,omitempty"`
	RetireAfterSeconds int                           `json:"retire_after_seconds,omitempty"`
	RetireApprovedBy   string                        `json:"retire_approved_by,omitempty"`
	RetireNotBefore    *time.Time                    `json:"retire_not_before,omitempty"`
	CredentialValid    bool                          `json:"credential_valid"`
	ConsumerAdoption   string                        `json:"consumer_adoption"`
	ConsumerStates     []staticRotationConsumerState `json:"consumer_states,omitempty"`
	// RotationPhase is the provider's phase model; a single-phase rotation
	// ran only with SinglePhaseAcknowledged (A240).
	RotationPhase           string     `json:"rotation_phase,omitempty"`
	SinglePhaseAcknowledged bool       `json:"single_phase_acknowledged,omitempty"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
	TerminalAt              *time.Time `json:"terminal_at,omitempty"`
}

func toSecretStaticRotationView(cmd store.SecretStaticRotationCommand) secretStaticRotationView {
	return secretStaticRotationView{
		ID: cmd.ID, Provider: cmd.Provider, ProviderType: cmd.ProviderType, Key: cmd.Key, OldRef: cmd.OldRef, NewRef: cmd.NewRef,
		Phase: cmd.Phase, Terminal: cmd.Terminal(), ExpectedVersion: cmd.ExpectedVersion, ResultVersion: cmd.ResultVersion,
		RestoredVersion: cmd.RestoredVersion, VerifyMode: cmd.VerifyMode, Error: cmd.Error, ScheduleID: cmd.ScheduleID,
		TTLSeconds: cmd.TTLSeconds, NewExpiresAt: cmd.NewExpiresAt,
		Consumers: cmd.Consumers, RetireAfterSeconds: cmd.RetireAfterSeconds, RetireApprovedBy: cmd.RetireApprovedBy,
		RetireNotBefore: cmd.RetireNotBefore, CredentialValid: staticRotationCredentialValid(cmd),
		SinglePhaseAcknowledged: cmd.SinglePhaseAcknowledged,
		ConsumerAdoption:        consumerAdoptionNotRequested,
		CreatedAt:               cmd.CreatedAt, UpdatedAt: cmd.UpdatedAt, TerminalAt: cmd.TerminalAt,
	}
}

// toStaticSecretRotationResponse renders a command in the rotation response
// shape so the manual route, the scheduler and the console read one contract.
func toStaticSecretRotationResponse(cmd store.SecretStaticRotationCommand) secretRotationResponse {
	resp := secretRotationResponse{
		Key: cmd.Key, OldRef: cmd.OldRef, NewRef: cmd.NewRef, Queued: !cmd.Terminal(),
		Completed: cmd.Phase == store.SecretStaticRotationCompleted,
		Error:     cmd.Error, CommandID: cmd.ID, Phase: cmd.Phase,
	}
	switch cmd.Phase {
	case store.SecretStaticRotationRolledBack:
		resp.RolledBack, resp.RollbackAttempted, resp.FailedPhase = true, true, "verify"
		if cmd.ResultVersion == 0 && len(cmd.SealedPreparation) > 0 {
			resp.FailedPhase = "stage"
		}
	case store.SecretStaticRotationRollbackFailed:
		resp.RollbackAttempted, resp.RollbackFailed, resp.FailedPhase = true, true, "verify"
		if cmd.ResultVersion == 0 && len(cmd.SealedPreparation) > 0 {
			resp.FailedPhase = "stage"
		}
		resp.RollbackError = store.SecretRotationScheduleRollbackError
	case store.SecretStaticRotationFailed:
		resp.FailedPhase = "stage"
		if cmd.NewRef != "" {
			resp.FailedPhase = "cutover"
		}
		if cmd.Error == staticRotationUnpublishedVerifyDetail || cmd.Error == staticRotationUnpublishedRevokeDetail {
			resp.FailedPhase = "verify"
		}
	case store.SecretStaticRotationRetirePending:
		resp.FailedPhase = "retire"
	}
	return resp
}

// getStaticSecretRotation serves one command's non-secret state.
func (a *API) getStaticSecretRotation(w http.ResponseWriter, r *http.Request) {
	if a.secrets == nil {
		a.writeProblem(w, secretsDisabledProblem())
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	cmd, err := a.store.GetSecretStaticRotationCommand(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		if errors.Is(err, store.ErrSecretStaticRotationCommandNotFound) {
			a.writeError(w, errStatus(http.StatusNotFound, "resource not found"))
			return
		}
		a.writeError(w, err)
		return
	}
	// C0356: a command for a secret in a restricted environment reads as missing
	// to a caller who is not a member of it.
	if err := a.requireSecretRead(r.Context(), tenantID, cmd.Key); err != nil {
		a.writeError(w, scopedSecretMissing(err, "resource not found"))
		return
	}
	view, err := a.staticRotationView(r.Context(), cmd)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// Read the exact worker receipt only for an authorized detail request.
	// Lists stay bounded and a historical success never inherits a later failure.
	if cmd.OutboxID > 0 && (cmd.Phase == store.SecretStaticRotationVerified || cmd.Phase == store.SecretStaticRotationRetirePending) {
		attempt, err := a.store.GetOutboxAttemptByKey(r.Context(), tenantID, store.SecretStaticRotationDestination, cmd.OutboxKey())
		if err != nil && !store.IsNotFound(err) {
			a.writeError(w, err)
			return
		}
		if err == nil {
			view.RetirementIssue = staticSessionRetirementIssue(cmd, attempt)
		}
	}
	a.writeJSON(w, http.StatusOK, view)
}

// Never return raw provider or outbox errors to the client.
func staticSessionRetirementIssue(cmd store.SecretStaticRotationCommand, attempt store.OutboxAttempt) string {
	const denied = "postgres_session_termination_denied"
	// Command and worker receipt are read separately. Suppress an inconsistent
	// pair rather than promising a retry that has just stopped.
	retrying := cmd.Phase == store.SecretStaticRotationVerified && attempt.Status == "pending"
	stopped := cmd.Phase == store.SecretStaticRotationRetirePending && attempt.Status == "failed"
	if (retrying || stopped) &&
		cmd.OutboxID > 0 && cmd.OutboxID == attempt.ID && attempt.Destination == store.SecretStaticRotationDestination &&
		attempt.Attempts > 0 && attempt.LastError == denied {
		return denied
	}
	return ""
}

// listStaticSecretRotations pages commands newest first, optionally for one
// secret (?key=).
func (a *API) listStaticSecretRotations(w http.ResponseWriter, r *http.Request) {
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
		a.writeError(w, err)
		return
	}
	if after == store.ZeroUUID {
		after = "" // first page: the keyset starts at the newest command
	}
	rows, err := a.store.ListSecretStaticRotationCommandsPage(r.Context(), tenantID, strings.TrimSpace(r.URL.Query().Get("key")), after, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	page := rows
	rows, err = a.readableStaticRotationCommands(r.Context(), tenantID, page)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]secretStaticRotationView, 0, len(rows))
	for _, row := range rows {
		view, err := a.staticRotationView(r.Context(), row)
		if err != nil {
			a.writeError(w, err)
			return
		}
		items = append(items, view)
	}
	next := ""
	if len(page) == limit {
		next = encodeCursor(page[len(page)-1].ID)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items, NextCursor: next})
}

// readableStaticRotationCommands leaves out commands for secrets in a restricted
// environment the caller is not a member of (C0356).
func (a *API) readableStaticRotationCommands(ctx context.Context, tenantID string, rows []store.SecretStaticRotationCommand) ([]store.SecretStaticRotationCommand, error) {
	out := make([]store.SecretStaticRotationCommand, 0, len(rows))
	for _, row := range rows {
		if err := a.requireSecretRead(ctx, tenantID, row.Key); err != nil {
			if errors.Is(err, errSecretScopeRead) {
				continue
			}
			return nil, err
		}
		out = append(out, row)
	}
	return out, nil
}

// staticRotationLiveRef names the provider credential a terminal command left
// in use: a completed (or retire-pending) command's successor, or the
// predecessor a failed or rolled-back command preserved. Empty when the
// command is not terminal or its outcome does not say.
func staticRotationLiveRef(cmd store.SecretStaticRotationCommand) string {
	switch cmd.Phase {
	case store.SecretStaticRotationCompleted, store.SecretStaticRotationRetirePending:
		return cmd.NewRef
	case store.SecretStaticRotationRolledBack, store.SecretStaticRotationFailed:
		return cmd.OldRef
	}
	return ""
}

// vaultedAccountRotationKey is the static rotation idempotency key of one
// check-out (A261 part 2): its check-in and its deadline queue one command.
func vaultedAccountRotationKey(requestID string) string { return "pam-checkout:" + requestID }

// vaultedAccountPredecessor is the credential a vaulted account's next
// rotation retires: the live one the last command left, else — before any
// rotation — the account its secret signs in as now (a two-account role), or
// nothing to name when issuing the successor itself invalidates the
// predecessor (an in-place, single-phase role). A role whose rotation mints a
// new principal cannot retire a credential it did not mint, so a check-out
// of it waits for its first rotation.
func (a *API) vaultedAccountPredecessor(ctx context.Context, tenantID, providerID, key, currentAccount string) (string, error) {
	provider, _, err := a.staticRotationProvider(tenantID, providerID, key)
	if err != nil {
		return "", err
	}
	latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, tenantID, key)
	switch {
	case err != nil:
		return "", err
	case found && !latest.Terminal():
		return "", errStatus(http.StatusConflict, staticRotationInFlightDetail)
	case found && latest.Phase == store.SecretStaticRotationRollbackFailed:
		return "", errStatus(http.StatusConflict, staticRotationUnresolvedDetail)
	}
	if found {
		live, err := a.liveStaticRotationPredecessor(ctx, tenantID, key, provider, latest)
		if err != nil {
			return "", errStatus(http.StatusConflict, staticReferenceReviewDetail)
		}
		if live != "" {
			return live, nil
		}
	}
	if pair, ok := staticRotationTwoUserAccounts(provider, key); ok {
		if currentAccount != pair[0] && currentAccount != pair[1] {
			return "", errStatus(http.StatusConflict, fmt.Sprintf(staticRotationTwoUserOldRefDetail, pair[0], pair[1]))
		}
		return currentAccount, nil
	}
	if staticRotationPhase(provider, key) == dynsecret.RotationSinglePhase {
		return staticRotationNoPredecessor, nil
	}
	return "", errStatus(http.StatusConflict, "this vaulted account has not been rotated yet: its first rotation must run before a check-out, so checking in can retire what was revealed")
}

// CheckVaultedAccountRotation says whether a check-out of a vaulted account
// could be retired by a rotation now.
func (a *API) CheckVaultedAccountRotation(ctx context.Context, tenantID, providerID, key, currentAccount string) error {
	if a.secrets == nil {
		return errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
	}
	_, err := a.vaultedAccountPredecessor(ctx, tenantID, providerID, key, currentAccount)
	return err
}

// QueueVaultedAccountRotation queues the static rotation that retires a
// check-out's revealed credential (A261 part 2), at its check-in or deadline,
// and returns the command's ID. The check-out names the command: a retry, or
// the deadline racing a check-in, finds the one command already queued. When
// that command ended without retiring the credential, another one follows it.
//
// Another rotation of the account may already be in flight when the check-out
// ends: one an operator or a schedule queued after the reveal (a reveal is
// refused while a rotation is in flight). It replaces the version the
// check-out revealed, so it retires the revealed credential too, and the
// check-out adopts it (A261-L1) instead of being refused with 409 at its
// check-in and retried at every deadline tick until it finishes.
func (a *API) QueueVaultedAccountRotation(ctx context.Context, tenantID, providerID, key, currentAccount, requestID string,
	revealedAt time.Time, revealedVersion int) (string, error) {
	return a.queueVaultedAccountRotation(ctx, tenantID, providerID, key, currentAccount, vaultedAccountRotationKey(requestID),
		"pam-checkout", "/api/v1/access/checkouts/"+requestID+"/checkin", revealedAt, revealedVersion)
}

// QueueSessionAccountRotation queues the one rotation that retires the
// console account a web console session's gateway signed in as, after the
// session ended (A273-O4). It is idempotent per session.
func (a *API) QueueSessionAccountRotation(ctx context.Context, tenantID, providerID, key, sessionID string, startedAt time.Time) (string, error) {
	return a.queueVaultedAccountRotation(ctx, tenantID, providerID, key, "", "pam-session:"+sessionID,
		"pam-session", "/api/v1/access/sessions/"+sessionID+"/end", startedAt, 0)
}

func (a *API) queueVaultedAccountRotation(ctx context.Context, tenantID, providerID, key, currentAccount, idempotencyKey, principal, route string,
	revealedAt time.Time, revealedVersion int) (string, error) {
	if a.secrets == nil {
		return "", errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
	}
	epoch, err := a.applicationSecretTenantEpoch(ctx, tenantID)
	if err != nil {
		return "", err
	}
	for {
		id := applicationSecretMutationEventID(tenantID, epoch, key, "static-rotate", crypto.SHA256Hex([]byte(idempotencyKey)))
		existing, err := a.store.GetSecretStaticRotationCommand(ctx, tenantID, id)
		if errors.Is(err, store.ErrSecretStaticRotationCommandNotFound) {
			break
		}
		if err != nil {
			return "", err
		}
		if !existing.Terminal() || existing.Phase == store.SecretStaticRotationCompleted {
			return existing.ID, nil
		}
		// This one ended and the credential still signs in: the next one follows it.
		idempotencyKey += ":after:" + existing.ID
	}
	if adopted, ok, err := a.inFlightRotationRetiringReveal(ctx, tenantID, providerID, key, currentAccount, revealedAt, revealedVersion); err != nil {
		return "", err
	} else if ok {
		return adopted, nil
	}
	oldRef, err := a.vaultedAccountPredecessor(ctx, tenantID, providerID, key, currentAccount)
	if err != nil {
		return "", err
	}
	req := secretRotationRequest{Provider: providerID, Key: key, OldRef: oldRef, AcknowledgeSinglePhase: true}
	_, binding, err := a.applicationSecretRequestBinding(tenantID, idempotencyKey, principal, "WORKER",
		route, "static-rotate", staticRotationSurface, key, req)
	if err != nil {
		return "", err
	}
	// The credential was shown to somebody. Its end waits for nobody.
	cmd, err := a.queueStaticSecretRotation(withRotationReviewedAs(ctx, principal), tenantID, idempotencyKey, binding, "", req)
	if err != nil {
		return "", err
	}
	a.auditSecret(ctx, "secret.rotation.queued", tenantID, key, 0)
	return cmd.ID, nil
}

// inFlightRotationRetiringReveal finds the account's rotation still in flight
// that retires what a check-out revealed (A261-L1): queued at or after the
// reveal, by the account's own provider, replacing exactly the revealed
// version, and retiring the account that was shown. Anything else is not
// adopted, and the in-flight refusal stands.
func (a *API) inFlightRotationRetiringReveal(ctx context.Context, tenantID, providerID, key, currentAccount string,
	revealedAt time.Time, revealedVersion int) (string, bool, error) {
	if revealedAt.IsZero() || revealedVersion <= 0 {
		return "", false, nil
	}
	latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, tenantID, key)
	if err != nil || !found || latest.Terminal() {
		return "", false, err
	}
	if latest.Provider != providerID || latest.ExpectedVersion != revealedVersion || latest.CreatedAt.Before(revealedAt) {
		return "", false, nil
	}
	ends, err := a.staticRotationEndsShownAccess(ctx, latest, currentAccount, revealedAt, revealedVersion)
	if err != nil || !ends {
		return "", false, err
	}
	return latest.ID, true, nil
}

// NativeWindowsAccountBound reports whether providerID rotates role as one
// exact Windows local account on its enrolled host (A268): a windows_local
// PAM target may vault only such an account.
func (a *API) NativeWindowsAccountBound(tenantID, providerID, role string) bool {
	if a.secrets == nil {
		return false
	}
	for _, p := range a.secrets.dynamicProviders(tenantID) {
		if p == nil || p.Name() != providerID {
			continue
		}
		native, ok := p.(interface{ StaticRotationBinding(role string) string })
		return ok && native.StaticRotationBinding(role) != ""
	}
	return false
}
