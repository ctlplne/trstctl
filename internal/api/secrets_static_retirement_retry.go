// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// A retirement that fails at the target ends the command as retire_pending with
// the predecessor still alive. It can be tried again: one event takes the command
// back to verified with an outbox intent of its own, and the worker retires as it
// did the first time. The request itself never calls the provider.

const (
	staticRetirementNotPendingDetail = "only a static-provider rotation whose predecessor retirement is pending can try it again"
	staticRetirementParentDetail     = "this rotation is one step of a coordinated change; recover it from that change"
	staticRetirementNewerDetail      = "a newer rotation of this secret has run, and this account may be the one in use now; rotate the secret again, or remove the account at the target"
	staticRetirementRestoredDetail   = "the secret holds the old credential again; store the current one or rotate before you retire it"
	staticRetirementForgottenDetail  = "trstctl made the credential that this secret uses now: set old_ref to %s so that this rotation retires it (none is only for a first rotation)"
)

// refuseForgottenStaticPredecessor refuses old_ref "none" for a role whose
// rotation makes a new account each time, once the newest rotation left an
// account that this one can retire. With "none" that account would stay alive.
func (a *API) refuseForgottenStaticPredecessor(ctx context.Context, tenantID string, current store.Secret,
	provider dynsecret.Provider, reference, receiverAuthority string) error {
	if reference != staticRotationNoPredecessor || staticRotationPhase(provider, current.Name) != dynsecret.RotationTwoPhase {
		return nil
	}
	latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, tenantID, current.Name)
	if err != nil || !found || !latest.Terminal() {
		return err
	}
	live, err := a.liveStaticRotationPredecessorForSecret(ctx, tenantID, current, provider, latest, receiverAuthority)
	switch {
	case errors.Is(err, errNativeStaticRotationPredecessorUnproved):
		return nil // naming it would be refused too
	case err != nil:
		return errStatus(http.StatusConflict, staticReferenceReviewDetail)
	case live == "":
		return nil
	}
	return errStatus(http.StatusConflict, fmt.Sprintf(staticRetirementForgottenDetail, live))
}

// staticRotationEndsShownAccess reports whether a rotation retires what a
// check-out showed: it changes the same account in place, or it names the shown
// account as the one it retires.
func (a *API) staticRotationEndsShownAccess(ctx context.Context, cmd store.SecretStaticRotationCommand, currentAccount string,
	revealedAt time.Time, revealedVersion int) (bool, error) {
	provider, _, err := a.staticRotationProvider(cmd.TenantID, cmd.Provider, cmd.Key)
	if err != nil {
		return false, err
	}
	if staticRotationPhase(provider, cmd.Key) == dynsecret.RotationSinglePhase {
		return true, nil
	}
	shown, err := a.store.RevealedRotationReference(ctx, cmd.TenantID, cmd.Provider, cmd.Key, revealedAt, revealedVersion)
	if err != nil {
		return false, err
	}
	if shown == "" {
		shown = currentAccount
	}
	return shown != "" && cmd.OldRef == shown, nil
}

// VaultedRotationReaches reports whether another rotation of a vaulted account
// can still retire the account reference that a check-out showed, and gives the
// reference in the form that may be shown to people.
func (a *API) VaultedRotationReaches(ctx context.Context, tenantID, providerID, key, currentAccount, shown string) (bool, string) {
	if a.secrets == nil {
		return true, ""
	}
	provider, _, err := a.staticRotationProvider(tenantID, providerID, key)
	if err != nil || dynsecret.HostedReferenceProviderType(provider) != "" {
		return true, ""
	}
	if _, pair := staticRotationTwoUserAccounts(provider, key); pair || staticRotationPhase(provider, key) == dynsecret.RotationSinglePhase {
		return true, shown
	}
	next, err := a.vaultedAccountPredecessor(ctx, tenantID, providerID, key, currentAccount)
	// A refusal is reported by the attempt to queue the rotation.
	return err != nil || next == shown, shown
}

// checkStaticRetirementRetry refuses a retirement that could end a credential in
// use: an account that later rotations may have taken up again, or one that the
// secret holds again.
func (a *API) checkStaticRetirementRetry(ctx context.Context, cmd store.SecretStaticRotationCommand) error {
	provider, _, _, err := a.staticRotationCommandProvider(ctx, cmd)
	if err != nil {
		return err
	}
	_, pair := staticRotationTwoUserAccounts(provider, cmd.Key)
	if pair || staticRotationPhase(provider, cmd.Key) == dynsecret.RotationSinglePhase {
		latest, found, err := a.store.LatestSecretStaticRotationCommandForKey(ctx, cmd.TenantID, cmd.Key)
		if err != nil {
			return err
		}
		if found && latest.ID != cmd.ID {
			return errStatus(http.StatusConflict, staticRetirementNewerDetail)
		}
	}
	current, err := a.secrets.be.Store.GetSecret(ctx, cmd.TenantID, cmd.Key)
	if err != nil {
		return err
	}
	if current.Version == cmd.ResultVersion || len(cmd.SealedOld) == 0 {
		return nil
	}
	held, err := a.secrets.open(ctx, cmd.TenantID, current.Sealed, sealAAD(cmd.TenantID, cmd.Key))
	defer secret.Wipe(held)
	if err != nil {
		return err
	}
	old, err := a.secrets.open(ctx, cmd.TenantID, cmd.SealedOld, staticRotationAAD(cmd.TenantID, cmd.ID, "old"))
	defer secret.Wipe(old)
	if err != nil {
		return err
	}
	if crypto.ConstantTimeEqual(held, old) {
		return errStatus(http.StatusConflict, staticRetirementRestoredDetail)
	}
	return nil
}

// RetryStaticRotationRetirement asks the worker for one more try of a retirement
// that ended as retire_pending. A command that is already being tried again is
// returned as it is.
func (a *API) RetryStaticRotationRetirement(ctx context.Context, tenantID, commandID string) (store.SecretStaticRotationCommand, error) {
	cmd, err := a.store.GetSecretStaticRotationCommand(ctx, tenantID, commandID)
	if err != nil {
		return cmd, err
	}
	if a.secrets == nil {
		return cmd, errStatus(http.StatusServiceUnavailable, staticRotationProviderUnavailableDetail)
	}
	if cmd.Phase == store.SecretStaticRotationVerified && cmd.RetireAttempt > 0 {
		return cmd, nil
	}
	if cmd.Phase != store.SecretStaticRotationRetirePending || !isStaticSecretRotation(cmd.Provider) || isDynamicLeaseRotation(cmd.Provider) {
		return cmd, errStatus(http.StatusConflict, staticRetirementNotPendingDetail)
	}
	if cmd.DependentChangeID != "" || cmd.CloudChangeID != "" {
		return cmd, errStatus(http.StatusConflict, staticRetirementParentDetail)
	}
	epoch, err := a.applicationSecretTenantEpoch(ctx, tenantID)
	if err != nil {
		return cmd, err
	}
	if cmd.TenantEpoch != epoch {
		return cmd, errStatus(http.StatusConflict, staticRetirementNotPendingDetail)
	}
	if err := a.checkStaticRetirementRetry(ctx, cmd); err != nil {
		return cmd, err
	}
	next := cmd.RetireAttempt + 1
	if err := a.appendAndProjectStaticRotation(ctx, tenantID, staticRotationEventID(cmd, "retire:"+strconv.Itoa(next)),
		projections.EventSecretStaticRotationAdvanced, projections.SecretStaticRotationAdvanced{
			ID: cmd.ID, TenantEpoch: cmd.TenantEpoch, FromPhase: cmd.Phase, Phase: store.SecretStaticRotationVerified, RetireAttempt: next,
		}); err != nil {
		return cmd, err
	}
	return a.store.GetSecretStaticRotationCommand(ctx, tenantID, commandID)
}

// retryStaticSecretRotationRetirement is POST /api/v1/secrets/rotations/{id}/retire.
//
//trstctl:mutation
func (a *API) retryStaticSecretRotationRetirement(w http.ResponseWriter, r *http.Request) {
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
	cmd, err := a.store.GetSecretStaticRotationCommand(r.Context(), tenantID, r.PathValue("id"))
	if errors.Is(err, store.ErrSecretStaticRotationCommandNotFound) {
		a.writeError(w, errStatus(http.StatusNotFound, "resource not found"))
		return
	} else if err != nil {
		a.writeError(w, err)
		return
	}
	// The same rights as starting a rotation of this secret.
	if err := a.requireSecretRead(r.Context(), tenantID, cmd.Key); err != nil {
		a.writeError(w, scopedSecretMissing(err, "resource not found"))
		return
	}
	if err := a.requireSecretWrite(r.Context(), tenantID, cmd.Key); err != nil {
		a.writeError(w, err)
		return
	}
	if isStaticSecretRotation(cmd.Provider) {
		if err := a.requireStaticRotationProviderWrite(r.Context(), tenantID, cmd.Provider); err != nil {
			a.writeError(w, err)
			return
		}
	}
	principal, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	_, binding, err := a.applicationSecretRequestBinding(tenantID, idempotencyKey, principal, r.Method, r.URL.EscapedPath(),
		"static-retire", staticRotationSurface, cmd.Key, struct{}{})
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.mutateBound(w, r, idempotencyKey, binding, func(ctx context.Context, tenantID string) (int, any, error) {
		next, err := a.RetryStaticRotationRetirement(ctx, tenantID, cmd.ID)
		if err != nil {
			return 0, nil, applicationSecretMutationError(err)
		}
		a.auditSecret(ctx, "secret.rotation.retirement_retried", tenantID, next.Key, 0)
		view, err := a.staticRotationView(ctx, next)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, view, nil
	})
}
