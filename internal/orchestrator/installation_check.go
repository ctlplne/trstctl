// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var installationCheckNamespace = uuid.MustParse("4e5f7b1c-2d1a-4f0e-9a64-6c3b8d52e1a7")

// InstallationReasonVerified is the lifecycle reason recorded when a verified
// installation check lets an issued certificate enter managed renewal.
const InstallationReasonVerified = "installation_verified"

// ErrInstallationProofChanged means the certificate, destination or choice
// moved after the host answered. The answer stays in history; nothing else
// changes until the operator checks again.
var ErrInstallationProofChanged = errors.New("orchestrator: the certificate, destination or renewal choice changed after the installation check")

// InstallationRefusal explains why a certificate cannot be checked on a
// destination yet, in words an operator can act on.
type InstallationRefusal struct{ Reason string }

func (e *InstallationRefusal) Error() string { return e.Reason }

func refuseInstallation(format string, args ...any) error {
	return &InstallationRefusal{Reason: fmt.Sprintf(format, args...)}
}

// InstallationReview is what the operator reviews before the host is asked.
// Its digest fences the request: if any reviewed fact changes, the request is
// refused and the operator previews again.
type InstallationReview struct {
	TenantID        string    `json:"tenant_id"`
	IdentityID      string    `json:"identity_id"`
	IdentityName    string    `json:"identity_name"`
	IdentityVersion uint64    `json:"identity_version"`
	IdentityStatus  string    `json:"identity_status"`
	OwnerID         string    `json:"owner_id"`
	CertificateID   string    `json:"certificate_id"`
	Fingerprint     string    `json:"fingerprint"`
	Serial          string    `json:"serial"`
	Issuer          string    `json:"issuer"`
	NotAfter        time.Time `json:"not_after"`
	KeyOrigin       string    `json:"key_origin"`
	TargetID        string    `json:"target_id"`
	TargetName      string    `json:"target_name"`
	TargetRevision  string    `json:"target_revision"`
	Connector       string    `json:"connector"`
	AgentID         string    `json:"agent_id"`
	VerifyAddress   string    `json:"verify_address"`
	ServerName      string    `json:"server_name"`
	RenewalKey      string    `json:"renewal_key"`
}

// Digest commits to every reviewed fact, including the renewal choice.
func (r InstallationReview) Digest() string {
	raw, err := json.Marshal(struct {
		Domain string             `json:"domain"`
		Review InstallationReview `json:"review"`
	}{"trstctl.installation-check.review.v1", r})
	if err != nil {
		return ""
	}
	return crypto.SHA256Hex(raw)
}

// ReviewInstallationCheck builds the review for one certificate and
// destination without changing anything.
func (o *Orchestrator) ReviewInstallationCheck(ctx context.Context, tenantID, identityID, targetID, renewalKey string) (InstallationReview, error) {
	if o == nil || o.store == nil {
		return InstallationReview{}, errors.New("orchestrator: installation checks are not configured")
	}
	var review InstallationReview
	err := o.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		review, _, err = o.reviewInstallationTx(ctx, tx, tenantID, identityID, targetID, renewalKey, false)
		return err
	})
	return review, err
}

// reviewInstallationTx reads and validates every fact the check depends on.
// With lock set it holds the identity and destination until the caller commits.
func (o *Orchestrator) reviewInstallationTx(ctx context.Context, tx pgx.Tx, tenantID, identityID, targetID, renewalKey string, lock bool) (InstallationReview, relay.InstallationCheckIntent, error) {
	var intent relay.InstallationCheckIntent
	switch renewalKey {
	case store.InstallationRenewalKeyUnchanged, store.InstallationRenewalKeyHostGenerated:
	default:
		return InstallationReview{}, intent, refuseInstallation("Choose what happens to the private key at the next renewal: keep it unchanged, or let the host agent create a new key.")
	}
	ident, version, err := o.store.IdentityApprovalTargetTx(ctx, tx, tenantID, identityID, lock)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return InstallationReview{}, intent, refuseInstallation("This certificate record does not exist in this organization.")
		}
		return InstallationReview{}, intent, err
	}
	if ident.Kind != store.KindX509Certificate {
		return InstallationReview{}, intent, refuseInstallation("Only an X.509 certificate can be checked on a TLS listener.")
	}
	switch State(ident.Status) {
	case StateIssued, StateDeployed:
	default:
		return InstallationReview{}, intent, refuseInstallation("This certificate is %s. Only an issued or deployed certificate can be checked; wait for any renewal to finish or review its lifecycle first.", ident.Status)
	}
	bound := boundDeploymentTargetID(ident)
	if bound == "" {
		return InstallationReview{}, intent, refuseInstallation("Bind this certificate to the destination where it is installed, then check again. Binding queues no work.")
	}
	if bound != targetID {
		return InstallationReview{}, intent, refuseInstallation("This certificate is bound to a different destination (%s). Check that destination, or change the binding first.", bound)
	}
	cert, found, err := o.store.ActiveIdentityCertificateTx(ctx, tx, tenantID, identityID)
	if err != nil {
		return InstallationReview{}, intent, err
	}
	if !found || cert.NotAfter == nil || len(cert.CertificateDER) == 0 {
		return InstallationReview{}, intent, refuseInstallation("This certificate has no active issued leaf to look for. Issue or renew it first.")
	}
	if !cert.NotAfter.After(time.Now()) {
		return InstallationReview{}, intent, refuseInstallation("The active leaf expired at %s. Renew or replace it before checking the installation.", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	var target store.DeploymentTarget
	if lock {
		target, err = o.store.DeploymentTargetForShareTx(ctx, tx, tenantID, targetID)
	} else {
		target, err = o.store.GetDeploymentTarget(ctx, tenantID, targetID)
	}
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return InstallationReview{}, intent, refuseInstallation("The destination %s does not exist in this organization.", targetID)
		}
		return InstallationReview{}, intent, err
	}
	if !target.Enabled {
		return InstallationReview{}, intent, refuseInstallation("The destination %q is disabled. Enable it before checking the installation.", target.Name)
	}
	intent = relay.InstallationCheckIntent{TargetID: target.ID, TargetRevision: target.RevisionID, Fingerprint: strings.ToLower(cert.Fingerprint)}
	if err := intent.BindHost(target.Type, target.Config); err != nil {
		return InstallationReview{}, intent, refuseInstallation("The destination %q cannot be checked: %v. Use a host file destination with an enrolled host agent, its certificate and key paths, a verification address and a server name.", target.Name, err)
	}
	if _, err := o.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config); err != nil {
		return InstallationReview{}, intent, refuseInstallation("The destination %q names a host agent that cannot run host jobs: %v.", target.Name, err)
	}
	owner := ident.OwnerID
	review := InstallationReview{
		TenantID: tenantID, IdentityID: ident.ID, IdentityName: ident.Name, IdentityVersion: version,
		IdentityStatus: ident.Status, OwnerID: owner, CertificateID: cert.ID, Fingerprint: strings.ToLower(cert.Fingerprint),
		Serial: cert.Serial, Issuer: cert.Issuer, NotAfter: cert.NotAfter.UTC(), KeyOrigin: cert.KeyOrigin,
		TargetID: target.ID, TargetName: target.Name, TargetRevision: target.RevisionID, Connector: target.Type,
		AgentID: intent.RequiredAgentID, VerifyAddress: intent.Address, ServerName: intent.ServerName, RenewalKey: renewalKey,
	}
	return review, intent, nil
}

// InstallationCheckRequest asks the destination's enrolled host whether it
// already serves the identity's active certificate with its own key.
type InstallationCheckRequest struct {
	IdentityID     string
	TargetID       string
	RenewalKey     string
	ReviewSHA256   string
	RequestedBy    string
	IdempotencyKey string
}

// RequestInstallationCheck appends the request, projects it and queues the
// read-only host job in one tenant transaction. The reviewed facts are read
// again under lock; a changed fact refuses the request.
func (o *Orchestrator) RequestInstallationCheck(ctx context.Context, tenantID string, in InstallationCheckRequest) (projections.InstallationCheckRequested, error) {
	var empty projections.InstallationCheckRequested
	if o == nil || o.log == nil || o.store == nil || o.outbox == nil {
		return empty, errors.New("orchestrator: installation checks are not configured")
	}
	key := strings.TrimSpace(in.IdempotencyKey)
	if key == "" {
		return empty, errors.New("orchestrator: an installation check needs an Idempotency-Key")
	}
	requestedBy := strings.TrimSpace(in.RequestedBy)
	if requestedBy == "" {
		if actor, ok := events.ActorFromContext(ctx); ok {
			requestedBy = actor.Subject
		}
	}
	identityID, targetID := strings.TrimSpace(in.IdentityID), strings.TrimSpace(in.TargetID)
	seed := []byte(tenantID + "\x00" + identityID + "\x00" + key)
	checkID := uuid.NewSHA1(installationCheckNamespace, append([]byte("check\x00"), seed...)).String()
	eventID := uuid.NewSHA1(installationCheckNamespace, append([]byte("event\x00"), seed...)).String()
	var requested projections.InstallationCheckRequested
	err := o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		review, intent, err := o.reviewInstallationTx(ctx, tx, tenantID, identityID, targetID, in.RenewalKey, true)
		if err != nil {
			return err
		}
		if review.Digest() != strings.TrimSpace(in.ReviewSHA256) {
			return ErrStaleLifecyclePreview
		}
		intent.CheckID, intent.ReviewSHA256 = checkID, review.Digest()
		if err := intent.Validate(); err != nil {
			return refuseInstallation("The destination cannot be checked: %v.", err)
		}
		requested = projections.InstallationCheckRequested{
			IdentityID: review.IdentityID, CertificateID: review.CertificateID, CheckID: checkID,
			TargetID: review.TargetID, TargetRevision: review.TargetRevision, AgentID: review.AgentID,
			Connector: review.Connector, VerifyAddress: review.VerifyAddress, ServerName: review.ServerName,
			RenewalKey: review.RenewalKey, Fingerprint: review.Fingerprint, ReviewSHA256: review.Digest(),
			RequestSHA256: intent.RequestDigest(), RequestedBy: requestedBy, IdempotencyKey: key,
		}
		if err := requested.Validate(); err != nil {
			return fmt.Errorf("orchestrator: %w", err)
		}
		raw, err := json.Marshal(requested)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(intent)
		if err != nil {
			return err
		}
		event, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventInstallationCheckRequested, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		if event.ID != eventID || event.Type != projections.EventInstallationCheckRequested ||
			event.TenantID != tenantID || !bytes.Equal(event.Data, raw) {
			return fmt.Errorf("%w: installation check request differs from the retained one", store.ErrIdempotencyConflict)
		}
		if err := o.proj.ApplyTx(ctx, tx, event); err != nil {
			return err
		}
		_, err = o.outbox.EnqueueIfAbsent(ctx, tx, Entry{
			TenantID: tenantID, Destination: relay.KindEndpointInstallationCheck,
			IdempotencyKey: "endpoint-installation-check:" + checkID, Payload: payload,
			EffectLane:        ConnectorTargetEffectLane(review.TargetID),
			RequiredAgentRole: "host", RequiredAgentID: review.AgentID,
		})
		return err
	})
	if err != nil {
		return empty, err
	}
	return requested, nil
}

// RecordInstallationCheckAnswer projects a host's signed answer under the
// claim's event id, so a retried report cannot change it.
func (o *Orchestrator) RecordInstallationCheckAnswer(ctx context.Context, tenantID, eventID string, answer projections.InstallationCheckAnswered) error {
	if o == nil || o.log == nil || strings.TrimSpace(eventID) == "" {
		return errors.New("orchestrator: installation check answers need an event id")
	}
	if err := answer.Validate(tenantID); err != nil {
		return fmt.Errorf("orchestrator: %w", err)
	}
	raw, err := json.Marshal(answer)
	if err != nil {
		return err
	}
	return o.withTenantCommand(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		event, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventInstallationCheckAnswered, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		if event.ID != eventID || event.Type != projections.EventInstallationCheckAnswered || event.TenantID != tenantID ||
			!bytes.Equal(event.Data, raw) {
			return fmt.Errorf("%w: installation check answer differs from the retained one", store.ErrIdempotencyConflict)
		}
		return o.proj.ApplyTx(ctx, tx, event)
	})
}

// TransitionAfterVerifiedInstallation records that a requester-installed
// certificate is served on its bound destination and enters managed renewal.
// Only the trusted agent-result receiver calls it, after recording the host's
// signed answer. Nothing is queued: the completed effect is the check itself.
func (o *Orchestrator) TransitionAfterVerifiedInstallation(ctx context.Context, tenantID, identityID, checkID string) error {
	if strings.TrimSpace(checkID) == "" {
		return errors.New("orchestrator: verified installation needs its check")
	}
	return o.transition(ctx, tenantID, identityID, StateDeployed, InstallationReasonVerified,
		nil, "", "", nil, nil, nil, nil, projections.InstallationCheckCompletedDestination,
		transitionOptions{verifiedInstallation: checkID})
}

// validateInstallationProofTx re-reads the answered check under the identity
// lock. The verified certificate, destination revision and host-key choice
// must all still be current.
func (o *Orchestrator) validateInstallationProofTx(ctx context.Context, tx pgx.Tx, tenantID string, locked store.Identity, checkID string) error {
	check, err := o.store.LatestInstallationCheckTx(ctx, tx, tenantID, locked.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInstallationProofChanged
	}
	if err != nil {
		return err
	}
	if check.CheckID != checkID || check.Status != store.InstallationCheckVerified ||
		check.RenewalKey != store.InstallationRenewalKeyHostGenerated || boundDeploymentTargetID(locked) != check.TargetID {
		return ErrInstallationProofChanged
	}
	cert, found, err := o.store.ActiveIdentityCertificateTx(ctx, tx, tenantID, locked.ID)
	if err != nil {
		return err
	}
	if !found || cert.ID != check.CertificateID || !strings.EqualFold(cert.Fingerprint, check.Fingerprint) {
		return ErrInstallationProofChanged
	}
	target, err := o.store.DeploymentTargetForShareTx(ctx, tx, tenantID, check.TargetID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInstallationProofChanged
	}
	if err != nil {
		return err
	}
	if !target.Enabled || target.RevisionID != check.TargetRevision {
		return ErrInstallationProofChanged
	}
	return nil
}
