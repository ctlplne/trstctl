// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var _ api.CodeSigningKeyOperations = (*servedCodeSigningService)(nil)

// SetKeyDisabled switches a key off or on. Switching off takes effect at once, by
// one person, and the others are told. It is recorded also for a key that is off:
// a new stop ends an approval to switch on that was given before it. Switching on
// a key that is on records nothing. Under two-person control switching on consumes one
// approval bound to the key, the action and the caller's Idempotency-Key.
func (s *servedCodeSigningService) SetKeyDisabled(ctx context.Context, tenantID, principal, keyID string, disabled bool, reason, idempotencyKey string) (api.CodeSigningKeyStatus, error) {
	if _, err := s.codeSigningKey(tenantID, keyID); err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if s.store == nil || s.log == nil {
		return api.CodeSigningKeyStatus{}, errors.New("codesign: switching a key needs the store and the event log")
	}
	state, found, err := s.store.GetCodeSigningKeyState(ctx, tenantID, keyID)
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if !disabled && (!found || !state.Disabled) {
		return s.keyStatus(ctx, tenantID, keyID)
	}
	if disabled {
		err = s.stopKey(ctx, tenantID, principal, keyID, reason, idempotencyKey)
	} else {
		err = s.startKey(ctx, tenantID, principal, keyID, reason, idempotencyKey, state.ChangedAt)
	}
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	return s.keyStatus(ctx, tenantID, keyID)
}

// stopKey switches a key off. The next signature reads the switch, so it holds on
// every replica and for requests that were approved before.
func (s *servedCodeSigningService) stopKey(ctx context.Context, tenantID, principal, keyID, reason, idempotencyKey string) error {
	operation := codeSigningOperationID(tenantID, "key-state:"+keyID+":"+projections.CodeSigningKeyActionDisable+":"+idempotencyKey)
	if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningKeyDisabled, operation, false,
		projections.CodeSigningKeyStateChanged{KeyID: keyID, Reason: reason, ChangedBy: principal}); err != nil {
		return fmt.Errorf("codesign: record the key change: %w", err)
	}
	return s.tellKeyStopped(ctx, tenantID, principal, keyID, operation)
}

// tellKeyStopped tells the approval channels, where the other people who decide
// about the key are, that one of them stopped it.
func (s *servedCodeSigningService) tellKeyStopped(ctx context.Context, tenantID, principal, keyID, operation string) error {
	if s.outbox == nil {
		return nil
	}
	alert, err := json.Marshal(notify.Alert{Kind: notify.KindSigningKeyStopped, TenantID: tenantID,
		OperationID: operation, Subject: keyID, Severity: notify.AlertSeverityCritical,
		Detail: principal + " switched off signing key " + keyID + ". It signs nothing until it is switched on again, also for requests that were approved before. Open Software Trust to read why."})
	if err != nil {
		return err
	}
	return s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := s.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: notify.DestinationApproval,
			IdempotencyKey: "signing-key-stopped:" + operation, EffectLane: notify.DestinationApproval + ":signing-key-stopped:" + operation,
			Payload: alert})
		return err
	})
}

// startKey switches a key on again, which under two-person control waits for a
// second person. The approval answers the state that the key has now: when somebody
// switches the key off again, an approval from before counts for nothing.
func (s *servedCodeSigningService) startKey(ctx context.Context, tenantID, principal, keyID, reason, idempotencyKey string, offSince time.Time) error {
	action, eventType := projections.CodeSigningKeyActionEnable, projections.EventCodeSigningKeyEnabled
	operation := codeSigningOperationID(tenantID, "key-state:"+keyID+":"+action+":"+idempotencyKey)
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey, action, eventType, operation,
		"switch on code-signing key "+keyID+": "+reason,
		[]string{"reason-sha256:" + crypto.SHA256Hex([]byte(reason)), "key-state-since:" + offSince.UTC().Format(time.RFC3339Nano)})
	if err != nil || done {
		return err
	}
	if err := s.appendKeyAdminEvent(ctx, tenantID, eventType, operation, approval != nil,
		projections.CodeSigningKeyStateChanged{KeyID: keyID, Reason: reason, ChangedBy: principal, Approval: approval}); err != nil {
		return fmt.Errorf("codesign: record the key change: %w", err)
	}
	return nil
}

// ListKeys returns the tenant's keys: those of the configuration, those made through the
// API and those that were exchanged. It reads the read models and never asks the signer to
// sign.
func (s *servedCodeSigningService) ListKeys(ctx context.Context, tenantID string) ([]api.CodeSigningKeyStatus, error) {
	lister, ok := s.cfg.Keys.(codeSigningKeyLister)
	if !ok || s.store == nil {
		return []api.CodeSigningKeyStatus{}, nil
	}
	made, err := s.store.ListCodeSigningKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	recorded := make(map[string]store.CodeSigningKey, len(made))
	for _, key := range made {
		recorded[key.KeyID] = key
	}
	infos := lister.CodeSigningKeys(tenantID)
	for _, key := range made {
		if key.SignerHandle != "" {
			infos = append(infos, codeSigningKeyInfo{ID: key.KeyID, Algorithm: key.Algorithm})
		}
	}
	slices.SortFunc(infos, func(a, b codeSigningKeyInfo) int { return strings.Compare(a.ID, b.ID) })
	ids := make([]string, 0, len(infos))
	for _, info := range infos {
		ids = append(ids, info.ID)
	}
	records, err := s.store.ListCodeSigningKeyRecords(ctx, tenantID, ids)
	if err != nil {
		return nil, err
	}
	out := make([]api.CodeSigningKeyStatus, 0, len(infos))
	leaves := make([]*certinfo.Info, len(infos))
	var fingerprints []string
	for i, info := range infos {
		out = append(out, s.describeKey(tenantID, info, records[i]))
		if leaf := s.listedLeaf(tenantID, info.ID, records[i]); leaf != nil {
			leaves[i] = leaf
			fingerprints = append(fingerprints, leaf.SHA256Fingerprint)
		}
	}
	certificates, err := s.store.CertificatesByFingerprints(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	for i := range out {
		key := recorded[out[i].KeyID]
		if key.SignerHandle != "" {
			out[i].Source = api.CodeSigningKeyFromAPI
		}
		compromised, err := s.compromisedKey(ctx, tenantID, out[i].KeyID)
		if err != nil {
			return nil, err
		}
		var known *store.Certificate
		if leaves[i] != nil {
			if certificate, ok := certificates[leaves[i].SHA256Fingerprint]; ok {
				known = &certificate
			}
		}
		settleKeyState(&out[i], key, leaves[i], known, compromised, now)
	}
	return out, nil
}

func (s *servedCodeSigningService) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *servedCodeSigningService) listedLeaf(tenantID, keyID string, rec store.CodeSigningKeyRecord) *certinfo.Info {
	der := rec.LeafDER
	if len(der) == 0 {
		if chain := s.cfg.KeyCertificates[codeSigningKeyIdentity(tenantID, keyID)]; len(chain) > 0 {
			der = chain[0]
		}
	}
	if len(der) == 0 {
		return nil
	}
	leaf, err := certinfo.Inspect(der)
	if err != nil {
		return nil
	}
	return &leaf
}

// compromisedKey reports whether the key is recorded as stolen or exposed: a certificate
// that carried it was revoked, or is being revoked, for keyCompromise.
func (s *servedCodeSigningService) compromisedKey(ctx context.Context, tenantID, keyID string) (bool, error) {
	keys, ok := s.cfg.Keys.(codeSigningPublicKeys)
	if !ok || s.store == nil {
		return false, nil
	}
	public, found := keys.CodeSigningPublicKey(ctx, tenantID, keyID)
	if !found {
		return false, nil
	}
	err := orchestrator.RefuseCompromisedSubjectKeyIn(ctx, s.store, tenantID, public)
	if errors.Is(err, crypto.ErrCompromisedKey) {
		return true, nil
	}
	return false, err
}

// keyEndsSoon is how long before its end a certificate is shown as ending soon.
const keyEndsSoon = 30 * 24 * time.Hour

// settleKeyState sets what a key's list entry says about signing: what closes it for good
// comes first, then the switch, then the dates of its certificate.
func settleKeyState(out *api.CodeSigningKeyStatus, key store.CodeSigningKey, leaf *certinfo.Info, known *store.Certificate,
	compromised bool, now time.Time,
) {
	out.Replaces, out.ReplacedBy, out.RetiredAt = key.Replaces, key.ReplacedBy, key.RetiredAt
	revoked := known != nil && known.Status == "revoked"
	if revoked {
		out.CertificateRevokedAt, out.CertificateRevocationReason = known.RevokedAt, known.RevocationReason
	}
	out.Compromised = compromised
	switch {
	case revoked || compromised:
		out.State = api.CodeSigningKeyRevoked
	case key.RetiredAt != nil:
		out.State = api.CodeSigningKeyRetired
	case out.State == api.CodeSigningKeyOff:
	case leaf != nil && now.After(leaf.NotAfter):
		out.State = api.CodeSigningKeyEnded
	case leaf != nil && now.Before(leaf.NotBefore):
		out.State = api.CodeSigningKeyNotYetValid
	}
	out.CertificateEndsSoon = leaf != nil && !now.After(leaf.NotAfter) && leaf.NotAfter.Sub(now) <= keyEndsSoon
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
	status := api.CodeSigningKeyStatus{KeyID: info.ID, State: api.CodeSigningKeyActive, Source: api.CodeSigningKeyFromConfiguration,
		Algorithm: info.Algorithm, Location: "signer", LastUsedAt: rec.LastUsedAt}
	if info.Provider != "" {
		status.Location = info.Provider
	}
	if rec.State != nil && rec.State.Disabled {
		at := rec.State.ChangedAt
		status.State, status.DisabledBy, status.DisabledReason, status.DisabledAt = api.CodeSigningKeyOff, rec.State.ChangedBy, rec.State.Reason, &at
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

// refuseClosedKey refuses a key that signs nothing, whatever its certificate says: it is
// switched off, exchanged, or recorded as compromised.
func (s *servedCodeSigningService) refuseClosedKey(ctx context.Context, tenantID, keyID string) error {
	if err := s.refuseDisabledKey(ctx, tenantID, keyID); err != nil {
		return err
	}
	if s.store == nil {
		return nil
	}
	compromised, err := s.compromisedKey(ctx, tenantID, keyID)
	if err != nil {
		return fmt.Errorf("codesign: read whether key %s is compromised: %w", keyID, err)
	}
	if compromised {
		return &api.CodeSigningRefusal{Code: api.CodeSigningKeyCompromised, Detail: "key " + keyID +
			" is recorded as stolen or exposed (a certificate for it was revoked for keyCompromise). It signs nothing again and gets no new certificate. " +
			"Move to a new key with code-signing keys exchange."}
	}
	key, found, err := s.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil {
		return fmt.Errorf("codesign: read whether key %s was exchanged: %w", keyID, err)
	}
	if found && key.RetiredAt != nil {
		return codeSigningKeyRetiredRefusal(keyID, key)
	}
	return nil
}

func codeSigningKeyRetiredRefusal(keyID string, key store.CodeSigningKey) *api.CodeSigningRefusal {
	return &api.CodeSigningRefusal{Code: api.CodeSigningKeyRetiredCode, Detail: fmt.Sprintf(
		"key %s was exchanged for %s on %s and signs nothing again. Sign with %s. The certificate of %s still verifies what it signed.",
		keyID, key.ReplacedBy, key.RetiredAt.UTC().Format(time.RFC3339), key.ReplacedBy, keyID)}
}

// refuseUnusableKey refuses a key that is switched off, or whose certificate
// has ended, has not begun or is revoked in trstctl. It runs before anybody is
// asked to approve a signature and again when the worker signs, because an
// approval can take days. An error that is not a refusal says that a fact could
// not be read; the worker then tries again later and signs nothing.
func (s *servedCodeSigningService) refuseUnusableKey(ctx context.Context, tenantID, keyID string) error {
	// A revoked certificate is named as such, ahead of the compromise it may report.
	closed := s.refuseClosedKey(ctx, tenantID, keyID)
	var refusal *api.CodeSigningRefusal
	compromisedOnly := errors.As(closed, &refusal) && refusal.Code == api.CodeSigningKeyCompromised
	if closed != nil && !compromisedOnly {
		return closed
	}
	der, err := s.keyLeaf(ctx, tenantID, keyID)
	if err != nil {
		return fmt.Errorf("codesign: read the certificate of key %s: %w", keyID, err)
	}
	if len(der) == 0 {
		return closed
	}
	leaf, err := certinfo.Inspect(der)
	if err != nil {
		return closed
	}
	now := s.clock()
	if s.store != nil {
		found, err := s.store.CertificatesByFingerprints(ctx, tenantID, []string{leaf.SHA256Fingerprint})
		if err != nil {
			return fmt.Errorf("codesign: read whether the certificate of key %s is revoked: %w", keyID, err)
		}
		if certificate := found[leaf.SHA256Fingerprint]; certificate.Status == "revoked" {
			return codeSigningRevokedRefusal(keyID, certificate, closed != nil)
		}
	}
	if closed != nil {
		return closed
	}
	switch {
	case now.After(leaf.NotAfter):
		return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateExpired, Detail: fmt.Sprintf(
			"the certificate of key %s ended on %s. Get a new certificate for the key with code-signing keys issue-certificate or attach-certificate, or move to a new key with code-signing keys exchange, then sign again.",
			keyID, leaf.NotAfter.UTC().Format(time.RFC3339))}
	case now.Before(leaf.NotBefore):
		return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateNotYetValid, Detail: fmt.Sprintf(
			"the certificate of key %s is valid from %s. Sign again from then, or attach a certificate that is valid now.",
			keyID, leaf.NotBefore.UTC().Format(time.RFC3339))}
	}
	return nil
}

// codeSigningRevokedRefusal offers only what can work: a compromised key gets no new
// certificate.
func codeSigningRevokedRefusal(keyID string, certificate store.Certificate, compromised bool) *api.CodeSigningRefusal {
	why := ""
	if certificate.RevocationReason != "" {
		why = " (" + certificate.RevocationReason + ")"
	}
	way := "Get a new certificate for the key with code-signing keys issue-certificate, or move to a new key with code-signing keys exchange."
	if compromised {
		way = "The key is recorded as stolen or exposed, so it gets no new certificate. Move to a new key with code-signing keys exchange."
	}
	return &api.CodeSigningRefusal{Code: api.CodeSigningCertificateRevoked,
		Detail: "the certificate of key " + keyID + " is revoked" + why + ". " + way}
}
