// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/migration"
	"trstctl.com/trstctl/internal/store"
)

// A change that the state of its object does not allow is refused before anybody is asked, by
// the same rule that refuses it when it runs. The check runs again for the approved call.

type mcpStateCheck func(a *API, ctx context.Context, tenantID string, r *http.Request, body []byte) error

// mcpStateChecks are the rules that can be read without doing the change, by operation.
var mcpStateChecks = map[string]mcpStateCheck{
	"transitionIdentity":           (*API).checkTransitionState,
	"bulkRevokeCertificates":       (*API).checkAnyCertificateToRevoke,
	"deployConnectorTarget":        (*API).checkDeployState,
	"testConnectorTarget":          (*API).checkTargetEnabled,
	"rollbackConnectorTarget":      (*API).checkTargetEnabled,
	"bindIdentityConnectorTarget":  (*API).checkBoundTargetEnabled,
	"deleteOwner":                  (*API).checkOwnerUnused,
	"retryDiscoveryRun":            (*API).checkDiscoveryRunRetry,
	"pauseDiscoverySchedule":       (*API).checkDiscoveryScheduleLive,
	"resumeDiscoverySchedule":      (*API).checkDiscoveryScheduleLive,
	"pauseSecretRotationSchedule":  (*API).checkRotationScheduleLive,
	"resumeSecretRotationSchedule": (*API).checkRotationScheduleLive,
	"pauseMigrationRun":            (*API).checkMigrationStep,
	"resumeMigrationRun":           (*API).checkMigrationStep,
	"rollbackMigrationRun":         (*API).checkMigrationStep,
	"endMigrationRun":              (*API).checkMigrationStep,
	"rotateSecret":                 (*API).checkSecretExists,
	"deleteSecret":                 (*API).checkSecretExists,
}

// mcpNamedObjectRequired reports whether the operation acts on an object that its path names,
// so that a request about one that does not exist reaches nobody. Writing a whole object can
// make it, and a channel is named by its family, so neither is held to this.
func mcpNamedObjectRequired(rt route) bool {
	if !strings.Contains(rt.path, "/{id}") {
		return false
	}
	kind := mcpObjectKind("id", rt.path)
	return kind != "" && kind != "channel" && rt.method != http.MethodPut
}

// checkMCPChangeState runs the check that names the operation, and the one for its object.
func (a *API) checkMCPChangeState(ctx context.Context, r *http.Request, tenantID string, rt route, body []byte) error {
	if a.store == nil {
		return nil
	}
	if mcpNamedObjectRequired(rt) {
		if id, ok := mcpPublicUUID(r.PathValue("id")); ok {
			_, err := mcpNamedObjects[mcpObjectKind("id", rt.path)](ctx, a.store, tenantID, id)
			if store.IsNotFound(err) {
				return errStatus(http.StatusNotFound, "there is no such object, so there is nothing to approve")
			}
			if err != nil {
				return err
			}
		}
	}
	if check := mcpStateChecks[rt.opID]; check != nil {
		err := check(a, ctx, tenantID, r, body)
		if store.IsNotFound(err) {
			return errStatus(http.StatusNotFound, "there is no such object, so there is nothing to approve")
		}
		return err
	}
	return nil
}

func (a *API) checkTransitionState(ctx context.Context, tenantID string, r *http.Request, body []byte) error {
	var req transitionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return errStatus(http.StatusBadRequest, "the request is not valid JSON")
	}
	if req.SelectedCertificateID != "" {
		return nil // The route reviews a selected renewal by its own fingerprint.
	}
	id := r.PathValue("id")
	identity, err := a.store.GetIdentity(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if identity.Status == req.To {
		return errStatus(http.StatusConflict, identity.Name+" is already "+req.To+
			", so there is nothing to approve. If you are repeating a call that ran, send it with its first Idempotency-Key to read its result.")
	}
	plan, err := a.identityTransitionPlan(ctx, tenantID, id, req)
	if err != nil {
		return lifecyclePreviewAPIError(err)
	}
	if !plan.Ready {
		return errStatus(http.StatusConflict, "this change would be refused: "+strings.Join(plan.refusals, " "))
	}
	return nil
}

func (a *API) checkAnyCertificateToRevoke(ctx context.Context, tenantID string, _ *http.Request, body []byte) error {
	var req struct {
		IDs []string `json:"certificate_ids"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.IDs) == 0 {
		return nil
	}
	for _, id := range req.IDs {
		cert, err := a.store.GetCertificate(ctx, tenantID, id)
		if store.IsNotFound(err) {
			return nil // The route says what it cannot find.
		}
		if err != nil {
			return err
		}
		if cert.Status != "revoked" {
			return nil
		}
	}
	return errStatus(http.StatusConflict, "every selected certificate is already revoked, so there is nothing to approve")
}

func (a *API) usableTarget(ctx context.Context, tenantID, id string) (store.DeploymentTarget, error) {
	target, err := a.store.GetDeploymentTarget(ctx, tenantID, id)
	if err != nil {
		return target, err
	}
	return target, requireDeploymentTargetEnabled(target)
}

func (a *API) checkTargetEnabled(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	_, err := a.usableTarget(ctx, tenantID, r.PathValue("id"))
	return err
}

func (a *API) checkBoundTargetEnabled(ctx context.Context, tenantID string, _ *http.Request, body []byte) error {
	var req struct {
		TargetID string `json:"target_id"`
	}
	if _, ok := json.Unmarshal(body, &req), req.TargetID != ""; !ok {
		return nil
	}
	_, err := a.usableTarget(ctx, tenantID, req.TargetID)
	return err
}

func (a *API) checkDeployState(ctx context.Context, tenantID string, r *http.Request, body []byte) error {
	var req struct {
		IdentityID string `json:"identity_id"`
	}
	if json.Unmarshal(body, &req) != nil || req.IdentityID == "" || a.orch == nil {
		return nil // The contract of the request names what is missing.
	}
	target, err := a.usableTarget(ctx, tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := a.requireTargetHostProfileUsable(ctx, tenantID, target, "deploy to "+target.Name); err != nil {
		return err
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, req.IdentityID)
	if err != nil {
		return err
	}
	if err := requireIdentityConnectorCompatible(identity, target); err != nil {
		return err
	}
	state, err := a.orch.State(ctx, tenantID, req.IdentityID)
	if err != nil {
		return err
	}
	return deployStateRefusal(state, identity, target)
}

func (a *API) checkOwnerUnused(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return a.store.CheckOwnerDeletionTx(ctx, tx, tenantID, r.PathValue("id"))
	})
	if errors.Is(err, store.ErrOwnerInUse) {
		return errStatus(http.StatusConflict, "This owner is still in use. Transfer credentials and expiry coverage. Keep this owner while a project, request or recoverable secret still refers to it.")
	}
	return err
}

func (a *API) checkDiscoveryRunRetry(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	run, err := a.store.GetDiscoveryRun(ctx, tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return discoveryRetryRefusal(run)
}

func (a *API) checkDiscoveryScheduleLive(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	schedule, err := a.store.GetDiscoverySchedule(ctx, tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	if schedule.RetiredAt != nil {
		return errStatus(http.StatusConflict, "this schedule is retired and can no longer be paused or resumed")
	}
	return nil
}

func (a *API) checkRotationScheduleLive(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	schedule, err := a.store.GetSecretRotationSchedule(ctx, tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	if schedule.RetiredAt != nil {
		return errStatus(http.StatusConflict, "this rotation schedule is retired and can no longer be paused or resumed")
	}
	return nil
}

// checkMigrationStep asks the run's own rules for the step without recording it.
func (a *API) checkMigrationStep(ctx context.Context, tenantID string, r *http.Request, body []byte) error {
	held, err := a.store.GetMigrationRun(ctx, tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	if err := refuseIncidentMigrationMutation(held.Run); err != nil {
		return err
	}
	var req struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &req)
	switch {
	case strings.HasSuffix(r.URL.Path, "/pause"):
		_, err = migration.PauseRun(held.Run, req.Reason)
	case strings.HasSuffix(r.URL.Path, "/resume"):
		_, _, err = migration.ResumeRun(held.Run)
	case strings.HasSuffix(r.URL.Path, "/rollback"):
		_, _, err = migration.StartRollback(held.Run, time.Now().UTC())
	case strings.HasSuffix(r.URL.Path, "/end"):
		_, err = migration.EndRun(held.Run, req.Reason)
	}
	if err != nil {
		return errStatus(http.StatusConflict, err.Error())
	}
	return nil
}

func (a *API) checkSecretExists(ctx context.Context, tenantID string, r *http.Request, _ []byte) error {
	name := r.PathValue("name")
	if name == "" || a.secrets == nil {
		return nil
	}
	// Whether a secret of another team exists is not for this caller to learn.
	if err := a.requireSecretWrite(ctx, tenantID, name); err != nil {
		return err
	}
	_, err := a.secrets.be.Store.GetSecret(ctx, tenantID, name)
	return err
}
