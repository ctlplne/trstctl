// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// An order that follows a refused certificate is a new request to the CA, so it
// needs its own key: the earlier key replays the refused certificate.
const externalCAAgainSuffix = ":again-"

func externalCAOrderKey(base string, generation int) string {
	if generation == 0 {
		return base
	}
	return base + externalCAAgainSuffix + strconv.Itoa(generation)
}

func externalCAOrderBase(key string) (string, int) {
	base, suffix, found := strings.Cut(key, externalCAAgainSuffix)
	if !found {
		return key, 0
	}
	generation, err := strconv.Atoi(suffix)
	if err != nil {
		return key, 0
	}
	return base, generation
}

// nextOrder is the key of the order to make for an operation. It refuses to make
// one while a refused certificate waits for a person.
func (r *externalCARegistry) nextOrder(ctx context.Context, tenantID, base string) (string, error) {
	note, found, err := r.store.ExternalCAOrderNote(ctx, tenantID, base)
	if err != nil || !found || note.Kind != store.ExternalCARefusedCertificate {
		return base, err
	}
	if note.Waiting() {
		return base, ca.StandingRefusal(note.Sentence())
	}
	return externalCAOrderKey(base, note.Generation+1), nil
}

// neededBy is when the certificate that an order replaces ends: the leaf that
// the request replaces, or the one the identity has in service now. Without
// either the order is an ordinary one.
func (r *externalCARegistry) neededBy(ctx context.Context, tenantID string, req api.ExternalCAIssueRequest) (time.Time, error) {
	if len(req.RenewsLeafDER) > 0 {
		info, err := certinfo.InspectDER(req.RenewsLeafDER)
		if err != nil {
			return time.Time{}, nil
		}
		return info.NotAfter, nil
	}
	if req.IdentityID == "" {
		return time.Time{}, nil
	}
	fingerprint, found, err := r.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, req.IdentityID)
	if err != nil || !found {
		return time.Time{}, err
	}
	certificate, err := r.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
	if store.IsNotFound(err) || err == nil && certificate.NotAfter == nil {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return *certificate.NotAfter, nil
}

// noteRefused records a certificate the rule refuses and, where the CA can
// revoke, queues its revocation.
func (r *externalCARegistry) noteRefused(authorityID string, canRevoke bool) ca.RefusedCertificateHandler {
	return func(ctx context.Context, operationKey string, req ca.IssueRequest, cert ca.Certificate, sentence string) error {
		base, generation := externalCAOrderBase(operationKey)
		note := projections.ExternalCAOrderNoted{AuthorityID: authorityID, OperationKey: base, IdentityID: req.IdentityID,
			Kind: store.ExternalCARefusedCertificate, Detail: sentence, Serial: cert.Serial,
			Revocation: store.ExternalCARevocationByHand, Generation: generation}
		var revoke *orchestrator.ExternalCARevokeRefused
		if canRevoke {
			note.Revocation = store.ExternalCARevocationRequested
			revoke = &orchestrator.ExternalCARevokeRefused{AuthorityID: authorityID, OperationKey: base,
				Serial: cert.Serial, CertificatePEM: cert.CertificatePEM}
		}
		// A delivery that runs again must not forget a revocation the CA has
		// already confirmed. While one is only requested, recording again makes
		// sure that its command exists.
		if current, found, err := r.store.ExternalCAOrderNote(ctx, req.TenantID, base); err != nil {
			return err
		} else if found && current.Serial == cert.Serial && current.Kind == store.ExternalCARefusedCertificate &&
			current.Revocation != store.ExternalCARevocationRequested {
			return nil
		}
		return r.orch.RecordExternalCAOrderNoted(ctx, req.TenantID, note, revoke)
	}
}

// noteAnswer keeps what the CA said, or is waited for, about an order that did
// not complete, with what trstctl saw of its own DNS record. A refused
// certificate has its own note. When the CA answered nothing at all, lost says why.
func (r *externalCARegistry) noteAnswer(ctx context.Context, m orchestrator.Message, orderErr error, seen, lost string) error {
	text := cmp.Or(ca.AnswerText(orderErr), lost)
	if seen != "" && !strings.Contains(text, seen) {
		text = strings.TrimSpace(text + " " + seen)
	}
	return r.noteSentence(context.WithoutCancel(ctx), m, text)
}

// noteSentence keeps a sentence for a person with the order of m.
func (r *externalCARegistry) noteSentence(ctx context.Context, m orchestrator.Message, text string) error {
	if text == "" || r.orch == nil {
		return nil
	}
	var payload ca.ExternalIssuePayload
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return nil
	}
	base, generation := externalCAOrderBase(m.IdempotencyKey)
	return r.orch.RecordExternalCAOrderNoted(ctx, m.TenantID, projections.ExternalCAOrderNoted{
		AuthorityID: payload.AuthorityID, OperationKey: base, IdentityID: payload.IdentityID,
		Kind: store.ExternalCAAnswer, Detail: ca.CleanSentence(text), Generation: generation}, nil)
}

// withAnswer adds what the CA said about this order to the error a caller gets.
func (r *externalCARegistry) withAnswer(ctx context.Context, tenantID, base string, err error) error {
	note, found, readErr := r.store.ExternalCAOrderNote(context.WithoutCancel(ctx), tenantID, base)
	if readErr != nil || !found {
		return err
	}
	return fmt.Errorf("%w. %s", err, note.Sentence())
}

// forgetAnswers clears an identity's earlier answers once a certificate that
// keeps the rule has arrived.
func (r *externalCARegistry) forgetAnswers(ctx context.Context, tenantID, identityID, operationKey string) error {
	if identityID == "" || r.orch == nil {
		return nil
	}
	if _, found, err := r.store.ExternalCAIdentityNote(ctx, tenantID, identityID); err != nil || !found {
		return err
	}
	return r.orch.RecordExternalCAOrdersCleared(ctx, tenantID, identityID, operationKey)
}

// DeliverExternalCARevokeRefused revokes, at the CA, a certificate that trstctl
// refused and never recorded.
func (r *externalCARegistry) DeliverExternalCARevokeRefused(ctx context.Context, m orchestrator.Message) error {
	var payload orchestrator.ExternalCARevokeRefused
	if err := json.Unmarshal(m.Payload, &payload); err != nil {
		return orchestrator.NoRequestSent(fmt.Errorf("server: decode refused certificate revocation: %w", err))
	}
	entry, ok := r.byID[payload.AuthorityID]
	if !ok || !entry.boundTo(m.TenantID) {
		return orchestrator.NoRequestSent(fmt.Errorf("server: external CA %q is not configured for this tenant", payload.AuthorityID))
	}
	ctx, health := watchReceiver(ctx)
	if err := ca.RevokeThrough(ctx, entry.revocationCA, ca.RevokeRequest{TenantID: m.TenantID, Serial: payload.Serial,
		CertificatePEM: payload.CertificatePEM, ReasonCode: refusedCertificateReason}); err != nil {
		return health.judge(err)
	}
	return r.orch.RecordExternalCARefusedRevoked(ctx, m.TenantID,
		projections.ExternalCARefusedRevoked{OperationKey: payload.OperationKey, Serial: payload.Serial})
}

// noteRevocationGivenUp records, with the CA's words, that the revocation of a
// refused certificate will not be tried again.
func (r *externalCARegistry) noteRevocationGivenUp(ctx context.Context, m orchestrator.Message, cause error) error {
	var payload orchestrator.ExternalCARevokeRefused
	if err := json.Unmarshal(m.Payload, &payload); err != nil || r.orch == nil {
		return nil
	}
	current, found, err := r.store.ExternalCAOrderNote(ctx, m.TenantID, payload.OperationKey)
	if err != nil || !found || current.Serial != payload.Serial || current.Revocation != store.ExternalCARevocationRequested {
		return err
	}
	answer := ca.AnswerText(cause)
	if answer == "" && cause != nil {
		answer = cause.Error()
	}
	detail := ca.CleanSentence(current.Detail + " The CA did not revoke it: " + ca.CleanAnswer(answer))
	return r.orch.RecordExternalCAOrderNoted(ctx, m.TenantID, projections.ExternalCAOrderNoted{
		AuthorityID: current.AuthorityID, OperationKey: current.OperationKey, IdentityID: current.IdentityID,
		Kind: current.Kind, Detail: detail, Serial: current.Serial, Revocation: store.ExternalCARevocationDeclined,
		Generation: current.Generation}, nil)
}

// refusedCertificateReason is CRL reason 5, cessationOfOperation: the
// certificate is never put to use.
const refusedCertificateReason = 5
