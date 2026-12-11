// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A failed connector receipt can belong to a replacement waiting for its
// first successful endpoint check. Starting a fresh deploy on this identity
// would neither recover the host's private key nor settle that rotation.
func (a *API) issuedDeliveryRecoveryReason(r *http.Request, tenantID string, row store.OperationLedgerRow, runID string) (string, error) {
	const issued = "The CA issued this certificate. Check the target's delivery receipt and served fingerprint before starting a replacement. A separate deployment cannot reuse its private key."
	if !validUUIDText(runID) || !applicationSectionAllowed(r.Context(), tenantID, authz.IncidentsRead) {
		return issued, nil
	}
	run, err := a.store.GetRemediationPlaybookRun(r.Context(), tenantID, runID)
	if store.IsNotFound(err) {
		return issued, nil
	}
	if err != nil {
		return "", err
	}
	var scope struct {
		Replacement string `json:"replacement_identity_id"`
	}
	if run.Action != "rotate" || json.Unmarshal(run.ScopeDelta, &scope) != nil || scope.Replacement != row.SubjectID {
		return issued, nil
	}
	switch run.Phase {
	case orchestrator.RotatePhaseAwaitingVerification:
		return fmt.Sprintf("Rotation %s is waiting for a signed check of the replacement on its target. Open this run in Incidents and inspect the endpoint and enrolled agent before retrying.", run.ID), nil
	case orchestrator.RotatePhaseVerifyFailedKept, orchestrator.RotatePhaseUnverifiedKept:
		return fmt.Sprintf("Rotation %s kept the original credential because the replacement was unverified. Open this run in Incidents, correct the target and start a reviewed rotation from the original identity.", run.ID), nil
	default:
		return issued, nil
	}
}
