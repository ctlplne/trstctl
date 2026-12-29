// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Code-signing key certificates (P9). A managed code-signing key signs only
// inside the isolated signer, but stock signing tools — jarsigner,
// osslsigncode, Notation — also need the certificate that names the key. The
// chain is attached through the API (P9-L1: checked against the key's public
// key and the codeSigning usage, recorded as codesign.certificate_attached,
// served on every replica from the next request on), or configured beside the
// key (code_signing.keys[].certificate_chain_file, checked at startup); an
// attached chain wins. A certificate request for the key is signed inside the
// signer, so any CA — trstctl's or a vendor's — can issue that certificate.

// KeyCertificate returns the key's chain and public key: the chain attached
// through the API, or else the configured one.
func (s *servedCodeSigningService) KeyCertificate(ctx context.Context, tenantID, keyID string) (api.CodeSigningKeyCertificate, error) {
	signer, err := s.codeSigningKey(tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	if s.store != nil {
		attached, err := s.store.GetCodeSigningKeyCertificate(ctx, tenantID, keyID)
		switch {
		case err == nil:
			at := attached.AttachedAt
			return describeCodeSigningChain(keyID, signer, attached.ChainDER, "attached", attached.AttachedBy, &at)
		case !store.IsNotFound(err):
			return api.CodeSigningKeyCertificate{}, err
		}
	}
	chain := s.cfg.KeyCertificates[codeSigningKeyIdentity(tenantID, keyID)]
	if len(chain) == 0 {
		return api.CodeSigningKeyCertificate{}, api.ErrNoCodeSigningKeyCertificate
	}
	return describeCodeSigningChain(keyID, signer, chain, "configured", "", nil)
}

// keyLeaf is the certificate that names the key, the attached one or else the configured one,
// or nothing. It asks neither the signer nor a provider for the key.
func (s *servedCodeSigningService) keyLeaf(ctx context.Context, tenantID, keyID string) ([]byte, error) {
	if s.store != nil {
		attached, err := s.store.GetCodeSigningKeyCertificate(ctx, tenantID, keyID)
		if err == nil && len(attached.ChainDER) > 0 {
			return attached.ChainDER[0], nil
		}
		if err != nil && !store.IsNotFound(err) {
			return nil, err
		}
	}
	if chain := s.cfg.KeyCertificates[codeSigningKeyIdentity(tenantID, keyID)]; len(chain) > 0 {
		return chain[0], nil
	}
	return nil, nil
}

func describeCodeSigningChain(keyID string, signer crypto.DigestSigner, chain [][]byte, source, attachedBy string, attachedAt *time.Time) (api.CodeSigningKeyCertificate, error) {
	leaf, err := certinfo.Inspect(chain[0])
	if err != nil {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("codesign: %s leaf: %w", source, err)
	}
	var out strings.Builder
	for _, der := range chain {
		out.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return api.CodeSigningKeyCertificate{
		KeyID: keyID, Algorithm: string(signer.Algorithm()), PublicKeyDER: append([]byte(nil), signer.Public().DER...),
		ChainPEM: out.String(), LeafFingerprint: leaf.SHA256Fingerprint, NotAfter: leaf.NotAfter,
		CodeSigningEKU: hasExtKeyUsage(leaf.ExtKeyUsages, "codeSigning"),
		Source:         source, AttachedBy: attachedBy, AttachedAt: attachedAt,
	}, nil
}

// maxCodeSigningChainCertificates bounds an attached chain.
const maxCodeSigningChainCertificates = 10

// AttachKeyCertificate attaches or rotates the key's chain (P9-L1). The chain
// is checked exactly as a configured one is at startup — its leaf names the
// key and may sign code — and also must not have expired; then it is recorded
// as codesign.certificate_attached and read from the next request on. The
// idempotency key names the attachment, so a retried request records it once.
func (s *servedCodeSigningService) AttachKeyCertificate(ctx context.Context, tenantID, principal, keyID, chainPEM, idempotencyKey string) (api.CodeSigningKeyCertificate, error) {
	return s.attachKeyCertificate(ctx, tenantID, principal, keyID, chainPEM, idempotencyKey, false)
}

// attachKeyCertificate attaches the chain. approvedAlready says that an approval of a larger
// command, which names the attachment, already covers it.
func (s *servedCodeSigningService) attachKeyCertificate(ctx context.Context, tenantID, principal, keyID, chainPEM, idempotencyKey string, approvedAlready bool) (api.CodeSigningKeyCertificate, error) {
	signer, err := s.codeSigningKey(tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	if s.store == nil || s.log == nil {
		return api.CodeSigningKeyCertificate{}, errors.New("codesign: attaching a chain needs the store and the event log")
	}
	compromised, err := s.compromisedKey(ctx, tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, err
	}
	if compromised {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: key %s is recorded as stolen or exposed; move to a new key with code-signing keys exchange",
			api.ErrCodeSigningChainInvalid, keyID)
	}
	chain, err := loadCodeSigningKeyChain([]byte(chainPEM), signer)
	if err != nil {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: %v", api.ErrCodeSigningChainInvalid, err)
	}
	if len(chain) > maxCodeSigningChainCertificates {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: a chain holds at most %d certificates", api.ErrCodeSigningChainInvalid, maxCodeSigningChainCertificates)
	}
	leaf, err := certinfo.Inspect(chain[0])
	if err != nil {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: leaf: %v", api.ErrCodeSigningChainInvalid, err)
	}
	if !time.Now().Before(leaf.NotAfter) {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: the leaf certificate expired at %s", api.ErrCodeSigningChainInvalid, leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if err := checkCodeSigningIssuerPins(chain, s.cfg.KeyIssuerPins[codeSigningKeyIdentity(tenantID, keyID)]); err != nil {
		return api.CodeSigningKeyCertificate{}, fmt.Errorf("%w: %v", api.ErrCodeSigningChainInvalid, err)
	}
	fingerprint := strings.ToLower(leaf.SHA256Fingerprint)
	attachment := codeSigningOperationID(tenantID, "certificate:"+keyID+":"+idempotencyKey)
	var approval *store.OperationApprovalUse
	done := false
	if !approvedAlready {
		approval, done, err = s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey,
			projections.CodeSigningKeyActionAttach, projections.EventCodeSigningCertificateAttached, attachment,
			"attach a certificate chain to code-signing key "+keyID,
			[]string{"leaf-sha256:" + fingerprint, "chain-sha256:" + crypto.SHA256Hex([]byte(chainPEM))})
		if err != nil {
			return api.CodeSigningKeyCertificate{}, err
		}
	}
	if !done {
		if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningCertificateAttached, attachment, approval != nil,
			projections.CodeSigningCertificateAttached{
				KeyID: keyID, ChainDER: chain, LeafFingerprint: fingerprint,
				NotAfter: leaf.NotAfter.UTC(), AttachedBy: principal, Approval: approval,
			}); err != nil {
			return api.CodeSigningKeyCertificate{}, fmt.Errorf("codesign: record the attached chain: %w", err)
		}
	}
	return s.KeyCertificate(ctx, tenantID, keyID)
}

// DetachKeyCertificate removes the chain attached to the key (C0374), so the
// configured chain, if there is one, is served again. Under dual control it
// consumes a single-use approval bound to the key and the leaf being removed.
func (s *servedCodeSigningService) DetachKeyCertificate(ctx context.Context, tenantID, principal, keyID, idempotencyKey string) (api.CodeSigningKeyCertificateDetached, error) {
	if _, err := s.codeSigningKey(tenantID, keyID); err != nil {
		return api.CodeSigningKeyCertificateDetached{}, err
	}
	if s.store == nil || s.log == nil {
		return api.CodeSigningKeyCertificateDetached{}, errors.New("codesign: detaching a chain needs the store and the event log")
	}
	configured := len(s.cfg.KeyCertificates[codeSigningKeyIdentity(tenantID, keyID)]) != 0
	detachment := codeSigningOperationID(tenantID, "certificate-detach:"+keyID+":"+idempotencyKey)
	attached, err := s.store.GetCodeSigningKeyCertificate(ctx, tenantID, keyID)
	if store.IsNotFound(err) {
		return api.CodeSigningKeyCertificateDetached{}, api.ErrNoCodeSigningKeyCertificate
	}
	if err != nil {
		return api.CodeSigningKeyCertificateDetached{}, err
	}
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey,
		projections.CodeSigningKeyActionDetach, projections.EventCodeSigningCertificateDetached, detachment,
		"remove the certificate chain attached to code-signing key "+keyID,
		[]string{"leaf-sha256:" + attached.LeafFingerprint})
	if err != nil {
		return api.CodeSigningKeyCertificateDetached{}, err
	}
	if !done {
		if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningCertificateDetached, detachment, approval != nil,
			projections.CodeSigningCertificateDetached{
				KeyID: keyID, LeafFingerprint: attached.LeafFingerprint, DetachedBy: principal, Approval: approval,
			}); err != nil {
			return api.CodeSigningKeyCertificateDetached{}, fmt.Errorf("codesign: record the detached chain: %w", err)
		}
	}
	return api.CodeSigningKeyCertificateDetached{KeyID: keyID, LeafFingerprint: attached.LeafFingerprint, ConfiguredChainServed: configured}, nil
}

// KeyAdminApprovalEnforced reports whether the certificate request, attach
// and detach of a key consume an exact single-use approval here (C0374).
func (s *servedCodeSigningService) KeyAdminApprovalEnforced() bool {
	gate, ok := s.cfg.Gate.(codeSigningExactApprovalGate)
	return ok && gate.CodeSigningApprovalRequired()
}

// codeSigningKeyAdminResourceID names one key-administration command for its
// approval: the key, the action, what it acts on and the caller's idempotency
// key. A second command needs a second approval.
func codeSigningKeyAdminResourceID(tenantID, keyID, action, idempotencyKey string, binding []string) string {
	return "codesign:" + crypto.SHA256Hex([]byte("trstctl:codesign-key-admin:v1\x00"+keyID+"\x00"+action+"\x00"+
		strings.Join(binding, "\x00")+"\x00"+store.CodeSigningIdempotencyKeyDigest(tenantID, idempotencyKey)))
}

// authorizeKeyAdmin asks for the single-use approval of one key-administration
// command when dual control is on (C0374). It returns the approval to embed in
// the command's event. done reports that this same command already consumed
// its approval in an earlier attempt, so nothing more is recorded.
func (s *servedCodeSigningService) authorizeKeyAdmin(ctx context.Context, tenantID, principal, keyID, idempotencyKey, action, eventType, operationID, reason string, binding []string) (*store.OperationApprovalUse, bool, error) {
	gate, ok := s.cfg.Gate.(codeSigningExactApprovalGate)
	if !ok || !gate.CodeSigningApprovalRequired() {
		return nil, false, nil
	}
	resourceID := codeSigningKeyAdminResourceID(tenantID, keyID, action, idempotencyKey, binding)
	intent := api.ApprovalIntent{
		TenantID: tenantID, ResourceKind: projections.CodeSigningKeyAdminApprovalKind, ResourceID: resourceID,
		ResourceName: keyID, Action: action, Requester: principal, Reason: reason,
		EvidenceRefs: append([]string{"key:" + keyID}, binding...),
	}
	authority, approved, why := gate.AuthorizeApproval(ctx, intent)
	if authority.Failure != nil {
		return nil, false, authority.Failure
	}
	if authority.RequestID == "" || authority.IntentDigest == "" ||
		authority.Requester != principal || authority.ResourceKind != intent.ResourceKind ||
		authority.ResourceID != resourceID || authority.Action != action ||
		authority.FromState != "" || authority.ToState != "" || authority.TargetVersion != 0 || authority.RequiredApprovals <= 0 {
		return nil, false, store.ErrApprovalDrifted
	}
	if !approved {
		if authority.Disposition == api.ApprovalDispositionConsumed {
			request, err := s.store.GetOperationApproval(ctx, tenantID, authority.RequestID)
			if err != nil {
				return nil, false, err
			}
			if request.ConsumedEventID == codeSigningApprovedEventID(tenantID, eventType+"\x00"+operationID) {
				return nil, true, nil
			}
		}
		if authority.Disposition == api.ApprovalDispositionDenied {
			return nil, false, codeSigningApprovalDenied(authority, why)
		}
		if why == "" {
			why = "this exact code-signing key change awaits a second member's approval"
		}
		return nil, false, &api.ApprovalRequiredError{Resource: resourceID, RequestID: authority.RequestID,
			IntentDigest: authority.IntentDigest, Reason: why, Disposition: authority.Disposition, Withdrawn: authority.Withdrawn}
	}
	return &store.OperationApprovalUse{
		RequestID: authority.RequestID, IntentDigest: authority.IntentDigest,
		Requester: authority.Requester, ResourceKind: authority.ResourceKind,
		ResourceID: authority.ResourceID, Action: authority.Action,
		RequiredApprovals: authority.RequiredApprovals,
		Reason:            authority.Reason, EvidenceRefs: append([]string(nil), authority.EvidenceRefs...),
	}, false, nil
}

// appendKeyAdminEvent records one key-administration event. An event that
// consumes an approval takes a UUID identity, which the approval store keeps
// beside the consumed approval.
func (s *servedCodeSigningService) appendKeyAdminEvent(ctx context.Context, tenantID, eventType, operationID string, approved bool, payload any) error {
	if !approved {
		return s.appendAndProject(ctx, tenantID, eventType, operationID, payload)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	candidate := events.Event{ID: codeSigningApprovedEventID(tenantID, eventType+"\x00"+operationID), Type: eventType, TenantID: tenantID, Data: data}
	if actor, ok := events.ActorFromContext(ctx); ok {
		candidate.Actor = &actor
	}
	event, err := s.log.Append(ctx, candidate)
	if err != nil {
		return err
	}
	return s.projector().Apply(ctx, event)
}

// checkCodeSigningIssuerPins holds an attached chain to the key's issuer
// allow-list (code_signing.keys[].allowed_issuer_sha256): with a list set, a
// certificate above the leaf must be one of the pinned CA certificates. The
// chain's links are already verified, so the leaf then descends from it.
func checkCodeSigningIssuerPins(chain [][]byte, pins []string) error {
	if len(pins) == 0 {
		return nil
	}
	for _, der := range chain[1:] {
		fingerprint := crypto.SHA256Hex(der)
		for _, pin := range pins {
			if strings.EqualFold(strings.TrimSpace(pin), fingerprint) {
				return nil
			}
		}
	}
	return errors.New("the chain holds none of the issuing CA certificates this key allows (allowed_issuer_sha256)")
}

// KeyCSR returns a PKCS #10 request for the key, signed inside the signer,
// asking for the codeSigning extended key usage. The use of the key is recorded
// (codesign.csr_signed) before the request is returned.
func (s *servedCodeSigningService) KeyCSR(ctx context.Context, tenantID, principal, keyID string, req api.CodeSigningKeyCSRRequest, idempotencyKey string) ([]byte, error) {
	signer, err := s.codeSigningKey(tenantID, keyID)
	if err != nil {
		return nil, err
	}
	// A closed key signs nothing, a certificate request included.
	if err := s.refuseClosedKey(ctx, tenantID, keyID); err != nil {
		return nil, err
	}
	// C0374: under dual control one approval covers one request for one
	// subject. It is consumed before the key signs.
	subject := crypto.SHA256Hex([]byte(strings.TrimSpace(req.CommonName)))
	request := codeSigningOperationID(tenantID, "csr:"+keyID+":"+idempotencyKey)
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey,
		projections.CodeSigningKeyActionCSR, projections.EventCodeSigningCSRAuthorized, request,
		"sign a certificate request with code-signing key "+keyID+" for "+strings.TrimSpace(req.CommonName),
		[]string{"common-name-sha256:" + subject})
	if err != nil {
		return nil, err
	}
	if approval != nil && !done {
		if s.store == nil || s.log == nil {
			return nil, errors.New("codesign: an approved certificate request needs the store and the event log")
		}
		if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningCSRAuthorized, request, true,
			projections.CodeSigningCSRAuthorized{KeyID: keyID, SubjectSHA256: subject, RequestedBy: principal, Approval: *approval}); err != nil {
			return nil, fmt.Errorf("codesign: record the approved certificate request: %w", err)
		}
	}
	csrDER, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		CommonName: strings.TrimSpace(req.CommonName), RequestedEKUs: []string{"codeSigning"},
	}, signer)
	if err != nil {
		return nil, fmt.Errorf("codesign: sign the certificate request: %w", err)
	}
	record, err := json.Marshal(map[string]string{"principal": principal, "key": keyID, "csr_sha256": crypto.SHA256Hex(csrDER)})
	if err != nil {
		return nil, err
	}
	if err := (codeSigningEventAuditor{log: s.log}).Audit(ctx, eventCodeSigningCSRSigned, tenantID, record); err != nil {
		return nil, fmt.Errorf("codesign: record the certificate request: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}), nil
}

const eventCodeSigningCSRSigned = "codesign.csr_signed"

func (s *servedCodeSigningService) codeSigningKey(tenantID, keyID string) (crypto.DigestSigner, error) {
	if s.cfg.Keys == nil || strings.TrimSpace(keyID) == "" {
		return nil, api.ErrCodeSigningKeyNotFound
	}
	signer, err := s.cfg.Keys.Signer(tenantID, keyID)
	if err != nil || signer == nil {
		return nil, api.ErrCodeSigningKeyNotFound
	}
	return signer, nil
}

func hasExtKeyUsage(usages []string, want string) bool {
	for _, usage := range usages {
		if usage == want {
			return true
		}
	}
	return false
}

// loadCodeSigningKeyChain reads a configured chain (leaf first) and checks it
// names the key: the leaf's public key must be the signer's.
func loadCodeSigningKeyChain(raw []byte, signer crypto.DigestSigner) ([][]byte, error) {
	var chain [][]byte
	for rest := raw; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("the file holds no PEM certificate")
	}
	leaf, err := certinfo.Inspect(chain[0])
	if err != nil {
		return nil, fmt.Errorf("leaf: %w", err)
	}
	if !strings.EqualFold(leaf.SPKISHA256, crypto.SHA256Hex(signer.Public().DER)) {
		return nil, errors.New("the leaf certificate does not name this key")
	}
	if !hasExtKeyUsage(leaf.ExtKeyUsages, "codeSigning") {
		return nil, errors.New("the leaf certificate lacks the codeSigning extended key usage")
	}
	// C0374: a configured chain is held to the same structure as an attached
	// one: each certificate signed by the next, the leaf already valid.
	if err := crypto.VerifyCertificateChainLinks(chain, time.Now()); err != nil {
		return nil, err
	}
	return chain, nil
}
