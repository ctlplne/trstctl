// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func (s *Server) RetryFirstIssuance(ctx context.Context, tenantID, identityID, requestKey, retryKey, reason string) (store.FirstIssuanceRetryReceipt, error) {
	return s.retryWithVaultIntent(ctx, tenantID, identityID, requestKey, retryKey, reason, "")
}

func (s *Server) RetryAfterVaultRefusal(ctx context.Context, tenantID, identityID, requestKey, retryKey, reason, pin string) (store.FirstIssuanceRetryReceipt, error) {
	if len(pin) != 64 {
		return store.FirstIssuanceRetryReceipt{}, store.ErrIssuanceRetryUnavailable
	}
	return s.retryWithVaultIntent(ctx, tenantID, identityID, requestKey, retryKey, reason, pin)
}

func (s *Server) retryWithVaultIntent(ctx context.Context, tenantID, identityID, requestKey, retryKey, reason, pin string) (store.FirstIssuanceRetryReceipt, error) {
	d, ok := s.obHandler.(*issuanceDispatcher)
	if !ok || d == nil {
		return store.FirstIssuanceRetryReceipt{}, store.ErrIssuanceRetryUnavailable
	}
	if note, found, err := s.store.ExternalCAIdentityNote(ctx, tenantID, identityID); err != nil {
		return store.FirstIssuanceRetryReceipt{}, err
	} else if found && note.Waiting() && pin == "" {
		return d.retryAfterRefusedCertificate(ctx, tenantID, note, requestKey, retryKey, reason)
	}
	if pin == "" {
		failed, found, err := s.store.FailedHostInstall(ctx, tenantID, identityID)
		if err != nil {
			return store.FirstIssuanceRetryReceipt{}, err
		}
		if found && (requestKey == "" || requestKey == failed.RequestKey) {
			return d.retryHostInstall(ctx, tenantID, identityID, retryKey, reason, failed)
		}
	}
	if requestKey == "" {
		return store.FirstIssuanceRetryReceipt{}, fmt.Errorf("%w: no refused certificate waits for this identity; give the request_key of the failed issuance", store.ErrIssuanceRetryUnavailable)
	}
	return s.orch.RequestFirstIssuanceRetryWithProof(ctx, tenantID, identityID, requestKey, retryKey, reason, pin,
		func(ctx context.Context, command store.FirstIssuanceRetryCommand, vault *store.VaultRecoveryGrant) (string, error) {
			return d.qualifyFirstIssuanceRetry(ctx, tenantID, command, vault)
		})
}

// retryAfterRefusedCertificate lets one more order be made after the CA sent a
// certificate that the rule refused.
func (d *issuanceDispatcher) retryAfterRefusedCertificate(ctx context.Context, tenantID string, note store.ExternalCAOrderNote, requestKey, retryKey, reason string) (store.FirstIssuanceRetryReceipt, error) {
	if err := d.orch.RecordExternalCARetryAllowed(ctx, tenantID, retryKey, projections.ExternalCARetryAllowed{
		IdentityID: note.IdentityID, OperationKey: note.OperationKey, Reason: reason}); err != nil {
		return store.FirstIssuanceRetryReceipt{}, err
	}
	return store.FirstIssuanceRetryReceipt{EventID: retryKey, IdentityID: note.IdentityID, RequestKey: requestKey}, nil
}

func (s *Server) FirstIssuanceRetryReadiness(ctx context.Context, tenantID, identityID, requestKey string) (api.FirstIssuanceRetryReadiness, error) {
	result := api.FirstIssuanceRetryReadiness{Reason: "The original issuance must be failed before requesting another attempt."}
	d, ok := s.obHandler.(*issuanceDispatcher)
	if !ok || d == nil {
		return result, nil
	}
	if note, found, err := d.store.ExternalCAIdentityNote(ctx, tenantID, identityID); err != nil {
		return result, err
	} else if found && note.Waiting() {
		result.Allowed, result.Reason = true, note.Sentence()
		return result, nil
	}
	if _, found, err := d.store.FailedHostInstall(ctx, tenantID, identityID); err != nil {
		return result, err
	} else if found {
		result.Allowed, result.Reason = true, "The installation ended without a certificate at its destination. Correct what it names, then choose Try again."
		return result, nil
	}
	var command store.FirstIssuanceRetryCommand
	err := d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		command, err = d.store.FirstIssuanceRetryCommandTx(ctx, tx, tenantID, identityID, requestKey, false)
		return err
	})
	if err != nil {
		return result, err
	}
	if command.Status != "failed" {
		return result, nil
	}
	var grant store.VaultRecoveryGrant
	proof, err := d.qualifyFirstIssuanceRetry(ctx, tenantID, command, &grant)
	if errors.Is(err, store.ErrIssuanceRetryUnavailable) {
		result.Reason = strings.TrimPrefix(err.Error(), store.ErrIssuanceRetryUnavailable.Error()+": ")
		return result, nil
	}
	if err != nil {
		return result, err
	}
	result.Allowed = true
	if proof == store.VaultRefusalReceipt {
		result.VaultRefusalSHA256 = grant.EvidenceSHA256
		result.Reason = "The Vault administrator supplied a refusal receipt. Confirm the cause was repaired before authorizing one new signing attempt. The worker checks the original request and refusal with Vault first."
		return result, nil
	}
	if proof == store.VaultSignedReceipt || proof == store.VaultSecondReceipt {
		result.Reason = "The Vault administrator supplied a signing receipt. Verify and recover the original certificate. This attempt cannot sign a new certificate."
		return result, nil
	}
	result.Reason = "The original certificate or a recoverable signing operation is retained. After correcting the failure, request one more attempt."
	return result, nil
}

func (d *issuanceDispatcher) qualifyFirstIssuanceRetry(ctx context.Context, tenantID string, command store.FirstIssuanceRetryCommand, vault *store.VaultRecoveryGrant) (string, error) {
	refuse := func(reason string) (string, error) {
		return "", fmt.Errorf("%w: %s", store.ErrIssuanceRetryUnavailable, reason)
	}
	if command.Identity.Status != string(orchestrator.StateIssued) && command.Identity.Status != string(orchestrator.StateDeployed) {
		return refuse("This identity has moved past its original issuance; review its current lifecycle state.")
	}
	certs, err := d.store.ListCertificatesByIssuanceIdempotencyKey(ctx, tenantID, "issue:"+command.OutboxKey)
	if err != nil {
		return "", err
	}
	if len(certs) > 1 {
		return refuse("Multiple certificates are recorded for the original request; reconcile them with the issuer first.")
	}
	if len(certs) == 1 {
		cert := certs[0]
		if cert.Status != "active" || cert.RevokedAt != nil || cert.NotAfter == nil || !cert.NotAfter.After(time.Now()) || len(cert.CertificateDER) == 0 || len(cert.CertificatePEM) == 0 {
			return refuse("The recorded certificate is no longer usable; follow replacement or revocation recovery.")
		}
		return "recorded_certificate", nil
	}
	if command.Identity.Status != string(orchestrator.StateIssued) {
		return refuse("No original certificate is recorded for this identity's current lifecycle state.")
	}
	var trigger transitionTrigger
	if json.Unmarshal(command.Payload, &trigger) != nil {
		return "", store.ErrIdempotencyConflict
	}
	selection, err := endpointIssuingAuthority(command.Identity.Attributes)
	if err != nil {
		return refuse("The original issuer selection must be restored before recovery.")
	}
	if selection.Source == "platform" || selection.Source == "private" {
		profile, err := d.recoveryLeafProfile(ctx, tenantID, trigger)
		if err != nil {
			return refuse("The original certificate profile revision cannot be verified. Restore its exact evidence before retrying; a newer profile cannot replace a pinned revision.")
		}
		if profile.MaxValidity > 0 && profile.MaxValidity <= crypto.IssuanceBackdateSkew() {
			return refuse("The pinned certificate profile leaves no usable lifetime after the NotBefore backdate. Editing the active profile does not change this accepted command. Review a new issuance or replacement with a usable profile and retain this failed request for audit; do not repeat this signing attempt.")
		}
	}
	ctx = withLeafCommand(ctx, d.idem, tenantID, command.OutboxKey)
	if strings.TrimSpace(trigger.SubjectCSRPEM) == "" && subjectCSRFromIdentity(command.Identity) == "" {
		subject, _, err := d.leafSubjectPreparation(ctx, tenantID, command.Identity.OwnerID, command.Identity.Name, []string{command.Identity.Name}, selection, false)
		secret.Wipe(subject.KeyPEM)
		if err != nil {
			return refuse("The original subject key is unavailable or its binding changed. Reconcile the historical request with its issuer; a new key cannot recover that certificate.")
		}
	}
	if selection.Source == "external" {
		key := ca.ExternalIssueKey(endpointBindingIssueKey(trigger, orchestrator.Message{IdempotencyKey: command.OutboxKey}), selection.ID)
		result, err := d.store.GetIssuedCertificateRecovery(ctx, tenantID, key)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
		if err == nil && len(result.CertificatePEM) > 0 && result.RequestBinding != "" && result.NotAfter != nil && result.NotAfter.After(time.Now()) {
			return "external_issuer_result", nil
		}
		// Consult the exact external command, never a nearby issuance for the
		// same name or CSR. A reference is a lookup hint even on older builds
		// where the outbound header may have been absent.
		attempt, lookupErr := d.store.GetOutboxAttemptByKey(ctx, tenantID, ca.DestinationExternalCAIssue, key)
		if lookupErr != nil && !errors.Is(lookupErr, pgx.ErrNoRows) {
			return "", lookupErr
		}
		if attempt.Attempts > 0 && enrollmentdiag.VaultSigningClass(attempt.LastError) != "" {
			ref := vaultpki.SigningAuditReference(tenantID, ca.ProviderIdempotencyKey(key))
			second := ca.VaultResubmissionKey(key)
			claims, err := d.store.ClaimedVaultAttempts(ctx, tenantID, []string{second})
			if err != nil {
				return "", err
			}
			used := claims[second]
			if used {
				ref = vaultpki.SigningAuditReference(tenantID, ca.ProviderIdempotencyKey(second))
			}
			if d.externalCAs != nil && attempt.Status == "failed" && attempt.Attempts < 2147483647 {
				entry := d.externalCAs.byID[selection.ID]
				if entry.boundTo(tenantID) && entry.meta.Type == "vaultpki" && entry.vaultRecovery != nil {
					if evidence, e := entry.vaultRecovery.inspect(ref); e == nil {
						kind := store.VaultSignedReceipt
						if evidence.Outcome == "refused" {
							if used {
								return refuse("Vault refused the additional signing attempt. Reconcile it with the issuer before requesting a replacement. No further signing attempt is authorized.")
							}
							if !evidence.MatchesRefusal(attempt.LastError) {
								return refuse("The refusal does not match the original Vault failure. Do not resubmit.")
							}
							kind = store.VaultRefusalReceipt
						} else if evidence.Outcome != "signed" {
							return refuse("Unsupported Vault evidence.")
						} else if used {
							kind = store.VaultSecondReceipt
						}
						grant, err := d.store.VaultRecoveryGrant(ctx, tenantID, key, evidence.Digest)
						if err == nil && grant.Attempts == attempt.Attempts {
							*vault = grant
							return kind, nil
						}
						if err != nil && !errors.Is(err, pgx.ErrNoRows) {
							return "", err
						}
					}
				}
			}
			return refuse("Check the selected Vault issuer's audit log for X-Correlation-Id " + ref +
				". Match the signing path and request ID to the response. Earlier versions may omit this header. A missing entry does not rule out signing. Do not resubmit.")
		}
		return refuse("No exact external-issuer result is retained. Reconcile the original request at the selected CA before requesting new issuance.")
	}
	leaf := leafCommand{tenantID: tenantID, key: command.OutboxKey, idem: d.idem}
	prepared, err := d.store.HasCompletedIdempotencyResult(ctx, tenantID, leaf.preparationKey("leaf-template:v1:"))
	if err != nil {
		return "", err
	}
	if !prepared {
		return refuse("This request has no retained signing operation. Reconcile its outcome with the original issuer before creating another certificate.")
	}
	return "prepared_signing_operation", nil
}
