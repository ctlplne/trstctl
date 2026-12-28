// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// retryHostInstall queues the first installation of an identity again, as it was accepted,
// after its job ended. The new job reads the destination and the scans as they are now.
func (d *issuanceDispatcher) retryHostInstall(ctx context.Context, tenantID, identityID, retryKey, reason string,
	failed store.FailedHostInstall) (store.FirstIssuanceRetryReceipt, error) {
	var none store.FirstIssuanceRetryReceipt
	refuse := func(why string) (store.FirstIssuanceRetryReceipt, error) {
		return none, fmt.Errorf("%w: %s", store.ErrIssuanceRetryUnavailable, why)
	}
	if err := d.identityStillPermitsIssuance(ctx, tenantID, identityID); err != nil {
		return refuse("this identity has left service, so nothing is installed for it")
	}
	var command store.FirstIssuanceRetryCommand
	if err := d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		command, err = d.store.FirstIssuanceRetryCommandTx(ctx, tx, tenantID, identityID, failed.RequestKey, false)
		return err
	}); err != nil {
		return none, err
	}
	var trigger transitionTrigger
	if err := json.Unmarshal(command.Payload, &trigger); err != nil {
		return none, store.ErrIdempotencyConflict
	}
	ident := command.Identity
	target, hostExecuted, err := d.hostRenewalTargetFor(ctx, tenantID, ident)
	if err != nil {
		return none, err
	}
	if !hostExecuted || strings.TrimSpace(trigger.SubjectCSRPEM) != "" {
		return refuse("its destination no longer lets the host make the key; enable the destination, then choose Try again")
	}
	binding, err := issuanceBindingForTrigger(trigger)
	if err != nil {
		return none, err
	}
	reviewed, err := d.reviewedSwitchingDNSNames(ctx, tenantID, ident)
	if err != nil {
		return none, err
	}
	names := orchestrator.IdentitySubjectNames(ident, target.Type, reviewed)
	if failed.JobID != 0 {
		if err := d.orch.RecordInstallationRetry(ctx, tenantID, identityID, failed.JobID, retryKey, reason); err != nil {
			return none, err
		}
	}
	if err := d.enqueueHostRenewal(ctx, tenantID, ident, target, ident.Name, names, nil, nil, nil, "", "",
		len(reviewed) > 0, binding, "host-issue:issue:"+command.OutboxKey); err != nil {
		return none, err
	}
	d.recordAgentRenewalDispatch(ctx, tenantID, ident, target, names, nil, nil, nil)
	return store.FirstIssuanceRetryReceipt{EventID: retryKey, IdentityID: identityID, RequestKey: failed.RequestKey, Attempts: 1}, nil
}
