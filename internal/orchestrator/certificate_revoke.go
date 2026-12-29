// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var ErrCertificateRevocationInvalid = errors.New("orchestrator: invalid certificate revocation request")
var ErrCertificateRevocationUnsupported = errors.New(projections.CertificateRevocationUnsupportedReason)

// ErrCertificateRevocationNeedsApproval means the set holds a CA certificate that
// a managed CA signed for a key held outside trstctl. Everything below it stops
// validating with it, so a second person decides, whatever the tenant's setting.
var ErrCertificateRevocationNeedsApproval = errors.New("orchestrator: revoking a CA certificate signed for a key held outside trstctl needs the approval of a second person")

// ErrCertificateAuthorityKeyDestroyed means the leaf's exact managed issuing CA
// key was destroyed by signed retirement. It is a kind of unsupported
// revocation: nothing can sign that CA's CRL or OCSP response any more, so the
// leaf can only be distrusted at relying parties, never revoked.
var ErrCertificateAuthorityKeyDestroyed = fmt.Errorf("%w: the issuing CA key was destroyed by signed retirement; nothing can publish its revocation", ErrCertificateRevocationUnsupported)

// ErrCertificateAuthorityKeyRevoked means the leaf's managed issuing CA had its
// key administratively revoked (A128). The key signs no CRL or OCSP response
// any more; revoking the CA's own certificate at its issuer is what makes its
// leaves stop validating, so a per-leaf revocation is unsupported.
var ErrCertificateAuthorityKeyRevoked = fmt.Errorf("%w: the issuing CA's key is revoked and signs no revocation list; its own certificate's revocation covers this leaf", ErrCertificateRevocationUnsupported)

// CertificateAbsentState is the state an approval records for a selected
// certificate that the inventory does not hold.
const CertificateAbsentState = "absent"

// ExternalCertificateAuthorityPrefix distinguishes a verified external registry
// binding from the UUID of a locally served CA ledger. It is never tenant input.
const ExternalCertificateAuthorityPrefix = "external:"

// CertificateRevocationChecks are separate: denied policy aborts the entire
// batch, while an unsupported issuer produces an explicit per-certificate error.
// Authority must verify actual certificate bytes/signature and issuer ledger;
// matching an issuer name, owner or serial alone is insufficient.
type CertificateRevocationChecks struct {
	Authorize func(context.Context, store.Certificate) error
	Authority func(context.Context, store.Certificate) (string, error)
	// Approval is the approval of this exact set where two-person control
	// applies. The batch spends it, and only if every member still has the
	// state the reviewers saw.
	Approval *store.OperationApprovalUse
}

func (o *Orchestrator) BulkRevokeCertificates(ctx context.Context, tenantID, commandKey, requestBinding string, ids []string, reason string, checks CertificateRevocationChecks) (BulkRevokeResult, error) {
	ctx, releaseTenant, admissionErr := o.beginTenantCommand(ctx, tenantID)
	if admissionErr != nil {
		return BulkRevokeResult{}, admissionErr
	}
	defer releaseTenant()

	if commandKey == "" || len(requestBinding) != 64 || len(ids) == 0 || len(ids) > projections.MaxCertificateRevocationBatch ||
		!crypto.IsValidRevocationReason(reason) || reason == "removeFromCRL" || checks.Authorize == nil || checks.Authority == nil {
		return BulkRevokeResult{}, ErrCertificateRevocationInvalid
	}
	selected := make([]string, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		parsed, err := uuid.Parse(id)
		if err != nil {
			return BulkRevokeResult{}, ErrCertificateRevocationInvalid
		}
		id = parsed.String()
		if !seen[id] {
			selected = append(selected, id)
			seen[id] = true
		}
	}
	sort.Strings(selected)
	var batch projections.CertificateRevocationBatchApplied
	// Preserve privacy -> history -> lifecycle -> certificate metadata -> rows.
	// Holding a tenant row before a history read can deadlock a rewrite/rebuild.
	err := o.store.WithPrivacyRecoveryBarrier(ctx, tenantID, "certificate revocation", func(ctx context.Context) error {
		return o.log.WithHistoryRead(ctx, func(ctx context.Context) error {
			return o.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
				tenant, err := o.store.LockLiveTenantRegistrationSnapshotTx(ctx, tx, tenantID)
				if err != nil {
					return err
				}
				registration, err := tenantRegistrationAtSequence(ctx, o.log, tenantID, tenant.EventSeq)
				if err != nil {
					return err
				}
				if err := projections.ValidateSchemaVersion(registration); err != nil {
					return err
				}
				if err := validateTenantRegistrationPayload(registration.Data, tenant.Name); err != nil {
					return err
				}
				coordinates, err := json.Marshal(struct {
					Domain               string
					TenantID             string
					RegistrationEventID  string
					RegistrationSequence uint64
					RegisteredAt         string
					CommandKey           string
				}{"trstctl.certificate-revocation.v1", tenantID, registration.ID, tenant.EventSeq, tenant.CreatedAt.UTC().Format(time.RFC3339Nano), commandKey})
				if err != nil {
					return err
				}
				eventID := "certificate-revocation:" + crypto.SHA256Hex(coordinates)
				// Recording holds metadata before certificate rows. Take it before
				// our command/row locks too, including retained-result projection.
				if err := o.store.LockCertificateMetadataOrderTx(ctx, tx, tenantID); err != nil {
					return err
				}
				if err := o.store.LockCertificateRevocationCommandTx(ctx, tx, tenantID, eventID); err != nil {
					return err
				}
				retained, found, err := o.log.EventByID(ctx, eventID)
				if err != nil {
					return err
				}
				if found {
					if retained.TenantID != tenantID || retained.Type != projections.EventCertificateRevocationBatchApplied ||
						json.Unmarshal(retained.Data, &batch) != nil || batch.RequestBinding != requestBinding || batch.Reason != reason ||
						!sameCertificateRevocationSelection(batch, selected) {
						return fmt.Errorf("%w: certificate revocation command already has a different meaning", store.ErrIdempotencyConflict)
					}
					return o.proj.ApplyTx(ctx, tx, retained)
				}
				batch = projections.CertificateRevocationBatchApplied{RequestBinding: requestBinding, Reason: reason,
					Items: make([]projections.CertificateRevocationItem, 0, len(selected))}
				certificates := make([]store.Certificate, 0, len(selected))
				members := make([]projections.RevocationSetMember, 0, len(selected))
				for _, id := range selected {
					certificate, err := o.store.CertificateForRevocationTx(ctx, tx, tenantID, id)
					if store.IsNotFound(err) {
						batch.Items = append(batch.Items, projections.CertificateRevocationItem{ID: id, Status: "failed", Error: "not found"})
						members = append(members, projections.RevocationSetMember{ID: id, State: CertificateAbsentState})
						continue
					}
					if err != nil {
						return err
					}
					if err := checks.Authorize(ctx, certificate); err != nil {
						return err
					}
					certificates = append(certificates, certificate)
					members = append(members, projections.RevocationSetMember{ID: id, State: certificate.Fingerprint})
				}
				action, err := o.revocationSetAction(ctx, tx, tenantID, certificates)
				if err != nil {
					return err
				}
				if action == projections.RevocationSetActionCACertificates && checks.Approval == nil {
					return ErrCertificateRevocationNeedsApproval
				}
				if checks.Approval != nil {
					if err := projections.ValidateRevocationSetUse(*checks.Approval, action, reason, members); err != nil {
						return err
					}
					if _, err := o.store.ValidateOperationApprovalUseTx(ctx, tx, tenantID, *checks.Approval, time.Now().UTC()); err != nil {
						return err
					}
					batch.Approval = checks.Approval
				}
				for _, certificate := range certificates {
					item, err := o.exactCertificateRevocationItem(ctx, tx, certificate, checks)
					if err != nil {
						return err
					}
					batch.Items = append(batch.Items, item)
				}
				if err := projections.ValidateCertificateRevocationBatch(batch); err != nil {
					return err
				}
				payload, err := json.Marshal(batch)
				if err != nil {
					return err
				}
				version := 1
				targets := make([]store.CertificateRevocationAuthorityTarget, 0, len(batch.Items))
				for _, item := range batch.Items {
					if item.Status == "queued" {
						version = projections.CertificateExternalRevocationSchemaVersion
					}
					if item.Status == "revoked" {
						issuer, issuerErr := o.store.IssuedCertificateForRevocationTx(ctx, tx, tenantID, item.CAID, item.Serial)
						if issuerErr != nil {
							return issuerErr
						}
						if !issuer.Revoked() {
							targets = append(targets, store.CertificateRevocationAuthorityTarget{
								CAID: item.CAID, Serial: item.Serial, Fingerprint: item.Fingerprint,
							})
						}
					}
				}
				eventTime := time.Now().UTC().Truncate(time.Microsecond)
				if len(targets) != 0 {
					first, claimErr := o.store.ClaimCertificateRevocationAuthority(ctx, store.CertificateRevocationAuthorityCommand{
						Event: events.Event{ID: eventID, Type: projections.EventCertificateRevocationBatchApplied,
							TenantID: tenantID, Time: eventTime, Data: payload, SchemaVersion: version},
						RequestBinding: requestBinding, Targets: targets,
					})
					if claimErr != nil {
						return claimErr
					}
					eventTime, payload, version = first.Event.Time, first.Event.Data, first.Event.SchemaVersion
					if err := json.Unmarshal(payload, &batch); err != nil || batch.RequestBinding != requestBinding ||
						batch.Reason != reason || !sameCertificateRevocationSelection(batch, selected) {
						return store.ErrIdempotencyConflict
					}
				}
				event, err := o.log.Append(ctx, events.Event{ID: eventID, Type: projections.EventCertificateRevocationBatchApplied, TenantID: tenantID, Time: eventTime, Data: payload, SchemaVersion: version})
				if err != nil {
					return err
				}
				if event.Type != projections.EventCertificateRevocationBatchApplied || event.TenantID != tenantID || string(event.Data) != string(payload) {
					return fmt.Errorf("%w: certificate revocation append resolved a different command", store.ErrIdempotencyConflict)
				}
				return o.proj.ApplyTx(ctx, tx, event)
			})
		})
	})
	if err != nil {
		return BulkRevokeResult{}, err
	}
	result := BulkRevokeResult{Items: make([]BulkRevokeItem, 0, len(batch.Items))}
	for _, item := range batch.Items {
		if item.Matched {
			result.TotalMatched++
		}
		switch item.Status {
		case "queued":
			result.TotalQueued++
		case "revoked":
			result.TotalRevoked++
		case "skipped":
			result.TotalSkipped++
		case "failed":
			result.TotalFailed++
		}
		result.Items = append(result.Items, BulkRevokeItem{ID: item.ID, Status: item.Status, Error: item.Error})
	}
	return result, nil
}

// revocationSetAction names the approval a set needs: the one of the people who decide a
// CA's own work when the set holds a CA certificate signed for a key held outside trstctl.
func (o *Orchestrator) revocationSetAction(ctx context.Context, tx pgx.Tx, tenantID string, certificates []store.Certificate) (string, error) {
	ids := make([]string, 0, len(certificates))
	for _, certificate := range certificates {
		ids = append(ids, certificate.ID)
	}
	signed, err := o.store.CASignedCertificateIDsTx(ctx, tx, tenantID, ids)
	if err != nil {
		return "", err
	}
	if len(signed) > 0 {
		return projections.RevocationSetActionCACertificates, nil
	}
	return projections.RevocationSetActionCertificates, nil
}

func (o *Orchestrator) exactCertificateRevocationItem(ctx context.Context, tx pgx.Tx, certificate store.Certificate, checks CertificateRevocationChecks) (projections.CertificateRevocationItem, error) {
	item := projections.CertificateRevocationItem{ID: certificate.ID, Matched: true}
	caID, err := checks.Authority(ctx, certificate)
	if errors.Is(err, ErrCertificateRevocationUnsupported) {
		item.Status, item.Error = "failed", ErrCertificateRevocationUnsupported.Error()
		return item, nil
	}
	if err != nil {
		return item, err
	}
	if caID == "" {
		return item, errors.New("orchestrator: certificate revocation resolved an empty authority")
	}
	if externalID, external := strings.CutPrefix(caID, ExternalCertificateAuthorityPrefix); external {
		item.Status, item.ExternalCAID = "queued", externalID
		item.Fingerprint, item.Serial = certificate.Fingerprint, certificate.Serial
		return item, nil
	}
	issuer, err := o.store.IssuedCertificateForRevocationTx(ctx, tx, certificate.TenantID, caID, certificate.Serial)
	if err != nil {
		return item, err
	}
	if certificate.Status == "revoked" && certificate.RevokedAt != nil && issuer.Revoked() &&
		certificate.RevokedAt.Equal(*issuer.RevokedAt) && crypto.IsValidRevocationReason(certificate.RevocationReason) &&
		crypto.CRLReasonCode(crypto.RevocationReason(certificate.RevocationReason)) == issuer.ReasonCode {
		item.Status, item.Error = "skipped", "already revoked"
		return item, nil
	}
	item.Status, item.CAID, item.Fingerprint, item.Serial = "revoked", caID, certificate.Fingerprint, certificate.Serial
	return item, nil
}

func sameCertificateRevocationSelection(batch projections.CertificateRevocationBatchApplied, selected []string) bool {
	retained := make([]string, 0, len(batch.Items))
	for _, item := range batch.Items {
		retained = append(retained, item.ID)
	}
	sort.Strings(retained)
	if len(retained) != len(selected) {
		return false
	}
	for i := range selected {
		if retained[i] != selected[i] {
			return false
		}
	}
	return true
}
