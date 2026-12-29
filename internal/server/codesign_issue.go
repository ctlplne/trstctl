// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// eventCodeSigningIssuanceStep records a step of getting a key's certificate, so that a
// repeat of the command after an interruption continues where it stopped: the request the
// key signed (the CA's approval is bound to its digest) and the chain the CA issued.
const eventCodeSigningIssuanceStep = "codesign.issuance_step"

type codeSigningIssuanceStep struct {
	Principal string `json:"principal"`
	Key       string `json:"key"`
	Step      string `json:"step"`
	PEM       string `json:"pem"`
}

// IssueKeyCertificate gets the key's certificate from a CA of this tenant in one command:
// the key signs a request, issue has the CA issue it, and the chain is attached to the key.
// Where two-person control is on, one approval covers the signed request and the attachment;
// the CA's own approval rules apply to the issuance, as for any managed-CA leaf. A repeat
// with the same idempotency key reuses the request that was signed and the chain that was
// issued, so nothing is signed or issued twice.
func (s *servedCodeSigningService) IssueKeyCertificate(ctx context.Context, tenantID, principal, keyID string, req api.CodeSigningKeyIssueRequest,
	idempotencyKey string, issue func(ctx context.Context, csrPEM string) (string, error),
) (api.CodeSigningKeyCertificate, error) {
	signer, err := s.codeSigningKey(tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	if s.store == nil || s.log == nil {
		return api.CodeSigningKeyCertificate{}, errors.New("codesign: issuing a certificate needs the store and the event log")
	}
	// Asked before the approval: a closed or compromised key gets no certificate.
	if err := s.refuseClosedKey(ctx, tenantID, keyID); err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	// The request is part of the command: the recorded request and chain belong to these exact
	// names, so another request under the same key is a command of its own.
	requested := crypto.SHA256Hex([]byte(strings.Join([]string{req.CAID, req.ProfileName, req.CommonName, fmt.Sprint(req.TTLSeconds)}, "\x00")))
	operation := codeSigningOperationID(tenantID, "issue-certificate:"+keyID+":"+idempotencyKey+":"+requested)
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey,
		projections.CodeSigningKeyActionIssueCertificate, projections.EventCodeSigningCertificateRequestAuthorized, operation,
		"get a certificate for code-signing key "+keyID+" from CA "+req.CAID+" under profile "+req.ProfileName+
			" for "+req.CommonName+". Approving lets the key sign a certificate request, lets the CA issue the certificate, and attaches it to the key",
		[]string{"ca:" + req.CAID, "profile:" + req.ProfileName, fmt.Sprintf("ttl-seconds:%d", req.TTLSeconds),
			"common-name-sha256:" + crypto.SHA256Hex([]byte(req.CommonName))})
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	csrPEM, err := s.issuanceCSR(ctx, tenantID, principal, keyID, req.CommonName, operation, approval, done, signer)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	chainPEM, found, err := s.issuanceStep(ctx, tenantID, operation, "chain")
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	if !found {
		if chainPEM, err = issue(ctx, csrPEM); err != nil {
			return api.CodeSigningKeyCertificate{}, err
		}
		if err := s.recordIssuanceStep(ctx, tenantID, principal, keyID, operation, "chain", chainPEM); err != nil {
			return api.CodeSigningKeyCertificate{}, err
		}
	}
	return s.attachKeyCertificate(ctx, tenantID, principal, keyID, chainPEM, idempotencyKey, true)
}

// issuanceCSR returns the request the key signed for this command: the one recorded by an
// earlier attempt, or a new one signed after the approval was consumed.
func (s *servedCodeSigningService) issuanceCSR(ctx context.Context, tenantID, principal, keyID, commonName, operation string,
	approval *store.OperationApprovalUse, approvalDone bool, signer crypto.DigestSigner,
) (string, error) {
	if csrPEM, found, err := s.issuanceStep(ctx, tenantID, operation, "csr"); err != nil || found {
		return csrPEM, err
	}
	if approval != nil && !approvalDone {
		if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningCertificateRequestAuthorized, operation, true,
			projections.CodeSigningCSRAuthorized{
				KeyID: keyID, SubjectSHA256: crypto.SHA256Hex([]byte(commonName)), RequestedBy: principal, Approval: *approval,
			}); err != nil {
			return "", fmt.Errorf("codesign: record the approved certificate request: %w", err)
		}
	}
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: commonName, RequestedEKUs: []string{"codeSigning"},
	}, signer)
	if err != nil {
		return "", fmt.Errorf("codesign: sign the certificate request: %w", err)
	}
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	if err := s.recordIssuanceStep(ctx, tenantID, principal, keyID, operation, "csr", csrPEM); err != nil {
		return "", err
	}
	return csrPEM, nil
}

func (s *servedCodeSigningService) issuanceStepEventID(tenantID, operation, step string) string {
	return codeSigningEventID(tenantID, eventCodeSigningIssuanceStep, operation+"\x00"+step)
}

func (s *servedCodeSigningService) issuanceStep(ctx context.Context, tenantID, operation, step string) (string, bool, error) {
	event, found, err := s.log.EventByID(ctx, s.issuanceStepEventID(tenantID, operation, step))
	if err != nil || !found {
		return "", false, err
	}
	var recorded codeSigningIssuanceStep
	if err := json.Unmarshal(event.Data, &recorded); err != nil || strings.TrimSpace(recorded.PEM) == "" {
		return "", false, fmt.Errorf("codesign: the recorded %s of this command cannot be read", step)
	}
	return recorded.PEM, true, nil
}

func (s *servedCodeSigningService) recordIssuanceStep(ctx context.Context, tenantID, principal, keyID, operation, step, pemText string) error {
	data, err := json.Marshal(codeSigningIssuanceStep{Principal: principal, Key: keyID, Step: step, PEM: pemText})
	if err != nil {
		return err
	}
	if _, err := s.log.Append(ctx, events.Event{
		ID: s.issuanceStepEventID(tenantID, operation, step), Type: eventCodeSigningIssuanceStep, TenantID: tenantID, Data: data,
	}); err != nil {
		return fmt.Errorf("codesign: record the %s of this command: %w", step, err)
	}
	return nil
}
