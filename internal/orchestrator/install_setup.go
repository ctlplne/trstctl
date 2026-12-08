// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"

	"trstctl.com/trstctl/internal/projections"
)

// IssueSetupSecret records a new setup secret for the install's tenant. The
// payload carries the secret's hash and expiry, never the secret.
func (o *Orchestrator) IssueSetupSecret(ctx context.Context, tenantID string, issued projections.SetupSecretIssued) error {
	if issued.SecretID == "" || issued.Hash == "" || issued.ExpiresAt.IsZero() {
		return errors.New("orchestrator: a setup secret needs an id, a hash and an expiry")
	}
	raw, err := json.Marshal(issued)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventSetupSecretIssued, tenantID, raw)
	return err
}

// RevokeSetupSecret records that a setup secret no longer works.
func (o *Orchestrator) RevokeSetupSecret(ctx context.Context, tenantID string, revoked projections.SetupSecretRevoked) error {
	if revoked.SecretID == "" {
		return errors.New("orchestrator: a setup secret revocation needs the secret id")
	}
	raw, err := json.Marshal(revoked)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventSetupSecretRevoked, tenantID, raw)
	return err
}

// RecordInstallClaimed records that the first administrator claimed the
// install. The claim route (a later slice) calls it in the same step as the
// administrator's member record.
func (o *Orchestrator) RecordInstallClaimed(ctx context.Context, tenantID string, claimed projections.InstallClaimed) error {
	if claimed.SecretID == "" || claimed.ClaimedBy == "" {
		return errors.New("orchestrator: a claim needs the secret id and the claiming subject")
	}
	raw, err := json.Marshal(claimed)
	if err != nil {
		return err
	}
	_, err = o.emit(ctx, projections.EventInstallClaimed, tenantID, raw)
	return err
}
