// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var _ api.CodeSigningKeyOperations = (*servedCodeSigningService)(nil)

// SetKeyDisabled switches a key off or on. A key that is already in the state
// asked for records nothing. Under two-person control the change consumes one
// approval bound to the key, the action and the caller's Idempotency-Key.
func (s *servedCodeSigningService) SetKeyDisabled(ctx context.Context, tenantID, principal, keyID string, disabled bool, reason, idempotencyKey string) (api.CodeSigningKeyStatus, error) {
	if _, err := s.codeSigningKey(tenantID, keyID); err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if s.store == nil || s.log == nil {
		return api.CodeSigningKeyStatus{}, errors.New("codesign: switching a key needs the store and the event log")
	}
	action, eventType, verb := projections.CodeSigningKeyActionEnable, projections.EventCodeSigningKeyEnabled, "switch on"
	if disabled {
		action, eventType, verb = projections.CodeSigningKeyActionDisable, projections.EventCodeSigningKeyDisabled, "switch off"
	}
	state, found, err := s.store.GetCodeSigningKeyState(ctx, tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if found && state.Disabled == disabled {
		return s.keyStatus(ctx, tenantID, keyID)
	}
	if !found && !disabled {
		return s.keyStatus(ctx, tenantID, keyID)
	}
	// The approval answers the state that the key has now. When somebody switches the key off
	// again, an approval to switch it on from before counts for nothing.
	since := "never"
	if found {
		since = state.ChangedAt.UTC().Format(time.RFC3339Nano)
	}
	operation := codeSigningOperationID(tenantID, "key-state:"+keyID+":"+action+":"+idempotencyKey)
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey, action, eventType, operation,
		verb+" code-signing key "+keyID+": "+reason, []string{"reason-sha256:" + crypto.SHA256Hex([]byte(reason)), "key-state-since:" + since})
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if !done {
		if err := s.appendKeyAdminEvent(ctx, tenantID, eventType, operation, approval != nil,
			projections.CodeSigningKeyStateChanged{KeyID: keyID, Reason: reason, ChangedBy: principal, Approval: approval}); err != nil {
			return api.CodeSigningKeyStatus{}, fmt.Errorf("codesign: record the key change: %w", err)
		}
	}
	return s.keyStatus(ctx, tenantID, keyID)
}

// ListKeys returns the tenant's configured keys. It reads the read models in
// one transaction and never asks the signer.
func (s *servedCodeSigningService) ListKeys(ctx context.Context, tenantID string) ([]api.CodeSigningKeyStatus, error) {
	lister, ok := s.cfg.Keys.(codeSigningKeyLister)
	if !ok || s.store == nil {
		return []api.CodeSigningKeyStatus{}, nil
	}
	infos := lister.CodeSigningKeys(tenantID)
	ids := make([]string, 0, len(infos))
	for _, info := range infos {
		ids = append(ids, info.ID)
	}
	records, err := s.store.ListCodeSigningKeyRecords(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]api.CodeSigningKeyStatus, 0, len(infos))
	for i, info := range infos {
		out = append(out, s.describeKey(tenantID, info, records[i]))
	}
	return out, nil
}

func (s *servedCodeSigningService) keyStatus(ctx context.Context, tenantID, keyID string) (api.CodeSigningKeyStatus, error) {
	keys, err := s.ListKeys(ctx, tenantID)
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	for _, key := range keys {
		if key.KeyID == keyID {
			return key, nil
		}
	}
	return api.CodeSigningKeyStatus{}, api.ErrCodeSigningKeyNotFound
}

func (s *servedCodeSigningService) describeKey(tenantID string, info codeSigningKeyInfo, rec store.CodeSigningKeyRecord) api.CodeSigningKeyStatus {
	status := api.CodeSigningKeyStatus{KeyID: info.ID, State: "active", Algorithm: info.Algorithm, Location: "signer", LastUsedAt: rec.LastUsedAt}
	if info.Provider != "" {
		status.Location = info.Provider
	}
	if rec.State != nil && rec.State.Disabled {
		at := rec.State.ChangedAt
		status.State, status.DisabledBy, status.DisabledReason, status.DisabledAt = "disabled", rec.State.ChangedBy, rec.State.Reason, &at
	}
	leaf, source := rec.LeafDER, "attached"
	if len(leaf) == 0 {
		source = "configured"
		if chain := s.cfg.KeyCertificates[codeSigningKeyIdentity(tenantID, info.ID)]; len(chain) > 0 {
			leaf = chain[0]
		}
	}
	if cert, err := certinfo.Inspect(leaf); len(leaf) > 0 && err == nil {
		notAfter := cert.NotAfter
		status.CertificateSource, status.CertificateSubject, status.CertificateIssuer = source, cert.Subject, cert.Issuer
		status.CertificateFingerprint, status.CertificateNotAfter = cert.SHA256Fingerprint, &notAfter
	}
	return status
}

// refuseDisabledKey refuses every use of a key that is switched off. A state that cannot be
// read is an error of its own: nobody may take it for a key that is on.
func (s *servedCodeSigningService) refuseDisabledKey(ctx context.Context, tenantID, keyID string) error {
	if s.store == nil {
		return nil
	}
	state, found, err := s.store.GetCodeSigningKeyState(ctx, tenantID, keyID)
	if err != nil {
		return fmt.Errorf("codesign: read whether key %s is switched off: %w", keyID, err)
	}
	if found && state.Disabled {
		return api.CodeSigningKeyDisabledRefusal(keyID, state.Reason)
	}
	return nil
}

// refuseUnusableKey refuses a key that is switched off, or whose certificate
// has ended, has not begun or is revoked in trstctl. It runs before anybody is
// asked to approve a signature and again when the worker signs, because an
// approval can take days. An error that is not a refusal says that a fact could
// not be read; the worker then tries again later and signs nothing.
func (s *servedCodeSigningService) refuseUnusableKey(ctx context.Context, tenantID, keyID string) error {
	if err := s.refuseDisabledKey(ctx, tenantID, keyID); err != nil {
		return err
	}
	der, err := s.keyLeaf(ctx, tenantID, keyID)
	if err != nil {
		return fmt.Errorf("codesign: read the certificate of key %s: %w", keyID, err)
	}
	if len(der) == 0 {
		return nil
	}
	leaf, err := certinfo.Inspect(der)
	if err != nil {
		return nil
	}
	now := time.Now()
	if s.now != nil {
		now = s.now()
	}
	switch {
	case now.After(leaf.NotAfter):
		return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateExpired, Detail: fmt.Sprintf(
			"the certificate of key %s ended on %s. Get a new certificate for the key and attach it with code-signing keys attach-certificate, then sign again.",
			keyID, leaf.NotAfter.UTC().Format(time.RFC3339))}
	case now.Before(leaf.NotBefore):
		return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateNotYetValid, Detail: fmt.Sprintf(
			"the certificate of key %s is valid from %s. Sign again from then, or attach a certificate that is valid now.",
			keyID, leaf.NotBefore.UTC().Format(time.RFC3339))}
	}
	if s.store == nil {
		return nil
	}
	found, err := s.store.CertificatesByFingerprints(ctx, tenantID, []string{leaf.SHA256Fingerprint})
	if err != nil {
		return fmt.Errorf("codesign: read whether the certificate of key %s is revoked: %w", keyID, err)
	}
	if found[leaf.SHA256Fingerprint].Status == "revoked" {
		return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateRevoked, Detail: fmt.Sprintf(
			"the certificate of key %s is revoked. Get a new certificate for the key, or move to a new key, and attach it with code-signing keys attach-certificate, then sign again.",
			keyID)}
	}
	return nil
}
