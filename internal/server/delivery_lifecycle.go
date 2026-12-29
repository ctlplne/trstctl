// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// deliveryOutcome is what a delivery receipt says about one certificate.
type deliveryOutcome struct {
	identityID  string
	fingerprint string
	delivered   bool
	// unverified marks a delivery whose listener then served something else:
	// a first installation stays unconfirmed, a renewal did not succeed.
	unverified bool
	// told marks a failure whose own notice tells the people: a delivery that
	// trstctl keeps trying, or one that an agent tries again.
	told   bool
	detail string
}

// followDelivery moves an identity's lifecycle with the receipt of its delivery.
// Queueing a delivery changes no state: an identity is deployed only once its
// target took the certificate. A renewal whose delivery failed reads as a failed
// renewal until an attempt succeeds. A first delivery that failed stays issued,
// and its receipt says why; its owner is told.
func followDelivery(ctx context.Context, orch *orchestrator.Orchestrator, st *store.Store, outbox *orchestrator.Outbox, tenantID string, out deliveryOutcome) error {
	if orch == nil || st == nil || out.identityID == "" {
		return nil
	}
	identity, err := st.GetIdentity(ctx, tenantID, out.identityID)
	if store.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("server: load delivered identity %s: %w", out.identityID, err)
	}
	if out.unverified {
		if orchestrator.State(identity.Status) != orchestrator.StateRenewing {
			return nil
		}
		out.delivered = false
	}
	switch orchestrator.State(identity.Status) {
	case orchestrator.StateIssued:
		if !out.delivered {
			if out.told {
				return nil
			}
			return queueDeliveryFailedNotice(ctx, st, outbox, identity, out)
		}
		// A credential-rotation replacement is marked deployed by its run.
		awaiting, err := rotationAwaitingVerification(ctx, st, tenantID, identity.Attributes)
		if err != nil || awaiting {
			return err
		}
		err = orch.TransitionAfterCompletedSideEffect(ctx, tenantID, identity.ID, orchestrator.StateDeployed,
			"delivered to its destination", "connector.deploy")
		return ignoreSuperseded(err)
	case orchestrator.StateRenewing:
		// Only the successor's delivery ends the renewal. A repeated delivery of
		// the certificate that is being replaced says nothing about it.
		cert, err := st.GetCertificateByFingerprint(ctx, tenantID, out.fingerprint)
		if out.fingerprint != "" && store.IsNotFound(err) {
			return nil
		}
		if out.fingerprint != "" && (err != nil || cert.ReplacesID == nil) {
			return err
		}
		if !out.delivered {
			return ignoreSuperseded(orch.FailRenewalDelivery(ctx, tenantID, identity.ID))
		}
		return ignoreSuperseded(orch.TransitionAfterCompletedSideEffect(ctx, tenantID, identity.ID, orchestrator.StateDeployed,
			"the renewed certificate was delivered", "connector.deploy"))
	case orchestrator.StateRenewalFailed:
		if !out.delivered {
			return nil
		}
		return ignoreSuperseded(orch.Transition(ctx, tenantID, identity.ID, orchestrator.StateDeployed,
			store.RenewalRetryDeployedReason))
	default:
		return nil
	}
}

// queueDeliveryFailedNotice tells the owner once for each certificate that its
// first delivery failed. A failed renewal is announced by its own transition.
func queueDeliveryFailedNotice(ctx context.Context, st *store.Store, outbox *orchestrator.Outbox, identity store.Identity, out deliveryOutcome) error {
	if outbox == nil {
		return nil
	}
	var owner store.Owner
	if found, err := st.GetOwner(ctx, identity.TenantID, identity.OwnerID); err == nil {
		owner = found
	} else if !store.IsNotFound(err) {
		return err
	}
	key := "delivery-failed:" + identity.ID + ":" + out.fingerprint
	payload, err := json.Marshal(notify.Alert{
		Kind: notify.KindDeliveryFailed, TenantID: identity.TenantID, OperationID: key, IdentityID: identity.ID,
		Subject: identity.Name, OwnerID: identity.OwnerID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		CertificateFingerprint: out.fingerprint, Severity: notify.AlertSeverityWarning,
		Detail: identity.Name + " is not installed: its delivery failed. Why: " + clipDeliveryDetail(out.detail) +
			". See /identities?identity=" + identity.ID + ".",
	})
	if err != nil {
		return err
	}
	return st.WithTenant(ctx, identity.TenantID, func(tx pgx.Tx) error {
		_, err := outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID: identity.TenantID, Destination: notify.DestinationRenewalFailure, IdempotencyKey: key, Payload: payload,
		})
		return err
	})
}

// ignoreSuperseded drops the refusal of an edge that another writer already took.
func ignoreSuperseded(err error) error {
	if errors.Is(err, orchestrator.ErrInvalidTransition) {
		return nil
	}
	return err
}
