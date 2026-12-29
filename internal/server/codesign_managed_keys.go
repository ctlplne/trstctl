// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/codesign"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// Code-signing keys made through the API. The signer generates and holds each one, as it
// does the keys of the configuration (AN-4); the control plane keeps the public half, the
// name and the signer's handle.

var _ api.CodeSigningKeyAdministration = (*servedCodeSigningService)(nil)

// signerKeyLookupTimeout bounds finding a key when a caller has no deadline of its own.
const signerKeyLookupTimeout = 10 * time.Second

// apiCodeSigningKeys resolves the keys of the configuration first, then the keys made
// through the API, binding each of those to the signer once.
type apiCodeSigningKeys struct {
	configured codesign.KeyResolver
	store      *store.Store
	bind       func(ctx context.Context, handle string) (crypto.DigestSigner, error)

	mu    sync.Mutex
	bound map[string]crypto.DigestSigner
}

func (r *apiCodeSigningKeys) Signer(tenantID, keyID string) (crypto.DigestSigner, error) {
	if signer, err := r.configured.Signer(tenantID, keyID); err == nil {
		return signer, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), signerKeyLookupTimeout)
	defer cancel()
	key, found, err := r.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil {
		return nil, err
	}
	if !found || key.SignerHandle == "" {
		return nil, fmt.Errorf("codesign: no key %s for tenant", keyID)
	}
	r.mu.Lock()
	signer := r.bound[key.SignerHandle]
	r.mu.Unlock()
	if signer != nil {
		return signer, nil
	}
	if signer, err = r.bind(ctx, key.SignerHandle); err != nil {
		return nil, fmt.Errorf("codesign: bind key %s in the signer: %w", keyID, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bound[key.SignerHandle] = signer
	return signer, nil
}

func (r *apiCodeSigningKeys) CodeSigningKeyMetadata(tenantID, keyID string) (string, bool) {
	if configured, ok := r.configured.(codeSigningPreviewKeyResolver); ok {
		if algorithm, found := configured.CodeSigningKeyMetadata(tenantID, keyID); found {
			return algorithm, true
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), signerKeyLookupTimeout)
	defer cancel()
	key, found, err := r.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil || !found || key.SignerHandle == "" {
		return "", false
	}
	return key.Algorithm, true
}

// codeSigningPublicKeys gives a key's public half without asking the signer for anything
// that a signature needs.
type codeSigningPublicKeys interface {
	CodeSigningPublicKey(ctx context.Context, tenantID, keyID string) ([]byte, bool)
}

func (r *apiCodeSigningKeys) CodeSigningPublicKey(ctx context.Context, tenantID, keyID string) ([]byte, bool) {
	if signer, err := r.configured.Signer(tenantID, keyID); err == nil {
		return signer.Public().DER, true
	}
	key, found, err := r.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil || !found || len(key.PublicKeyDER) == 0 {
		return nil, false
	}
	return key.PublicKeyDER, true
}

func (r *apiCodeSigningKeys) CodeSigningKeys(tenantID string) []codeSigningKeyInfo {
	if lister, ok := r.configured.(codeSigningKeyLister); ok {
		return lister.CodeSigningKeys(tenantID)
	}
	return nil
}

// signerCodeSigningKeys makes and binds keys in the isolated signer.
func signerCodeSigningKeys(client *signing.Client) (
	func(ctx context.Context, handle string, algorithm crypto.Algorithm) (crypto.DigestSigner, error),
	func(ctx context.Context, handle string) (crypto.DigestSigner, error),
) {
	bind := func(ctx context.Context, handle string) (crypto.DigestSigner, error) {
		return client.SignerForHandleWithPurpose(ctx, handle, signing.PurposeCodeSign)
	}
	generate := func(ctx context.Context, handle string, algorithm crypto.Algorithm) (crypto.DigestSigner, error) {
		key, err := client.GenerateConstrainedKeyHandle(ctx, algorithm, handle, []signing.KeyPurpose{signing.PurposeCodeSign}, signing.PurposeCodeSign)
		// A repeated command, or another replica, made it first.
		if status.Code(err) == codes.AlreadyExists {
			return bind(ctx, handle)
		}
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	return generate, bind
}

// checkNewKeyName refuses a name that cannot be taken, before anybody is asked to approve.
func (s *servedCodeSigningService) checkNewKeyName(ctx context.Context, tenantID, keyID, replaces string) error {
	if _, ok := s.configuredKey(tenantID, keyID); ok {
		return &api.CodeSigningRefusal{Code: api.CodeSigningKeyExists, Detail: "the configuration already names a key " + keyID + ". Choose another name."}
	}
	key, found, err := s.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil {
		return err
	}
	// A repeat of the command that made this key continues it.
	if found && (replaces == "" || key.Replaces != replaces) {
		return &api.CodeSigningRefusal{Code: api.CodeSigningKeyExists, Detail: "there is already a key " + keyID + ", or there was one. Choose another name."}
	}
	return nil
}

func (s *servedCodeSigningService) configuredKey(tenantID, keyID string) (codeSigningKeyInfo, bool) {
	if lister, ok := s.cfg.Keys.(codeSigningKeyLister); ok {
		for _, info := range lister.CodeSigningKeys(tenantID) {
			if info.ID == keyID {
				return info, true
			}
		}
	}
	return codeSigningKeyInfo{}, false
}

// CreateKey makes a key in the signer under a new name. Under two-person control it consumes
// one approval bound to the name and the algorithm.
func (s *servedCodeSigningService) CreateKey(ctx context.Context, tenantID, principal string, req api.CodeSigningKeyCreateRequest, idempotencyKey string) (api.CodeSigningKeyStatus, error) {
	if err := s.keyAdministrationReady(); err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	algorithm, err := codeSigningAlgorithm(req.Algorithm)
	if err != nil {
		return api.CodeSigningKeyStatus{}, &api.CodeSigningRefusal{Code: api.CodeSigningAlgorithmUnsupported,
			Detail: "choose ecdsa-p256, rsa-2048, rsa-3072 or rsa-4096"}
	}
	operation := codeSigningOperationID(tenantID, "key-create:"+req.KeyID+":"+idempotencyKey)
	existing, found, err := s.store.GetCodeSigningKey(ctx, tenantID, req.KeyID)
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	// The answer to the command that made it was lost: give it again.
	if found && existing.SignerHandle == codeSigningKeyHandle(tenantID, req.KeyID, operation) {
		return s.keyStatus(ctx, tenantID, req.KeyID)
	}
	if err := s.checkNewKeyName(ctx, tenantID, req.KeyID, ""); err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, req.KeyID, idempotencyKey,
		projections.CodeSigningKeyActionCreate, projections.EventCodeSigningKeyCreated, operation,
		"make a code-signing key "+req.KeyID+" ("+string(algorithm)+") in the signer",
		[]string{"algorithm:" + string(algorithm)})
	if err != nil {
		return api.CodeSigningKeyStatus{}, err
	}
	if !done {
		if err := s.makeKey(ctx, tenantID, principal, req.KeyID, "", algorithm, operation, approval); err != nil {
			return api.CodeSigningKeyStatus{}, err
		}
	}
	return s.keyStatus(ctx, tenantID, req.KeyID)
}

func (s *servedCodeSigningService) keyAdministrationReady() error {
	if s.store == nil || s.log == nil || s.cfg.GenerateKey == nil {
		return errors.New("codesign: making keys needs the signer, the store and the event log")
	}
	return nil
}

// codeSigningKeyHandle names a new key in the signer after the command that makes it, so a
// repeat finds the same key and no other command can take it over.
func codeSigningKeyHandle(tenantID, keyID, operation string) string {
	return "codesign-" + crypto.SHA256Hex([]byte("trstctl:codesign-api-key:v1\x00" + tenantID + "\x00" + keyID + "\x00" + operation))[:32]
}

func (s *servedCodeSigningService) makeKey(ctx context.Context, tenantID, principal, keyID, replaces string, algorithm crypto.Algorithm,
	operation string, approval *store.OperationApprovalUse,
) error {
	handle := codeSigningKeyHandle(tenantID, keyID, operation)
	signer, err := s.cfg.GenerateKey(ctx, handle, algorithm)
	if err != nil {
		return fmt.Errorf("codesign: make key %s in the signer: %w", keyID, err)
	}
	if err := s.appendKeyAdminEvent(ctx, tenantID, projections.EventCodeSigningKeyCreated, operation, approval != nil,
		projections.CodeSigningKeyCreated{
			KeyID: keyID, Algorithm: string(signer.Algorithm()), SignerHandle: handle,
			PublicKeyDER: append([]byte(nil), signer.Public().DER...), Replaces: replaces, CreatedBy: principal, Approval: approval,
		}); err != nil {
		return fmt.Errorf("codesign: record the new key: %w", err)
	}
	return nil
}

// ExchangeKey makes a new key in place of one, gets the new key its certificate when the
// request names a CA and a profile, and then closes the old key for signing. The old key's
// certificate still verifies what it signed. One approval covers the key's steps; the CA's
// own approval rules apply to the certificate. A repeat with the same idempotency key
// continues where the command stopped.
func (s *servedCodeSigningService) ExchangeKey(ctx context.Context, tenantID, principal, keyID string, req api.CodeSigningKeyExchangeRequest,
	idempotencyKey string, issue func(ctx context.Context, csrPEM string) (string, error),
) (api.CodeSigningKeyStatus, error) {
	none := api.CodeSigningKeyStatus{}
	if err := s.keyAdministrationReady(); err != nil {
		return none, err
	}
	old, err := s.codeSigningKey(tenantID, keyID)
	if err != nil {
		return none, err
	}
	if req.CAID == "" {
		leaf, err := s.keyLeaf(ctx, tenantID, keyID)
		if err != nil {
			return none, err
		}
		if len(leaf) > 0 {
			return none, &api.CodeSigningRefusal{Code: api.CodeSigningCertificateNeeded,
				Detail: "key " + keyID + " has a certificate, so its successor needs one: name the CA and the code-signing profile (--ca, --profile)"}
		}
	}
	retired, found, err := s.store.GetCodeSigningKey(ctx, tenantID, keyID)
	if err != nil {
		return none, err
	}
	if found && retired.RetiredAt != nil {
		if retired.ReplacedBy == req.NewKeyID {
			return s.keyStatus(ctx, tenantID, req.NewKeyID)
		}
		return none, codeSigningKeyRetiredRefusal(keyID, retired)
	}
	if err := s.checkNewKeyName(ctx, tenantID, req.NewKeyID, keyID); err != nil {
		return none, err
	}
	operation := codeSigningOperationID(tenantID, "key-exchange:"+keyID+":"+req.NewKeyID+":"+idempotencyKey)
	reason := "exchange code-signing key " + keyID + " for a new key " + req.NewKeyID + " and close " + keyID + " for signing"
	binding := []string{"new-key:" + req.NewKeyID}
	if req.CAID != "" {
		reason += "; CA " + req.CAID + " issues the new key's certificate under profile " + req.ProfileName + " for " + req.CommonName
		binding = append(binding, "ca:"+req.CAID, "profile:"+req.ProfileName, fmt.Sprintf("ttl-seconds:%d", req.TTLSeconds),
			"common-name-sha256:"+crypto.SHA256Hex([]byte(req.CommonName)))
	}
	approval, done, err := s.authorizeKeyAdmin(ctx, tenantID, principal, keyID, idempotencyKey,
		projections.CodeSigningKeyActionExchange, projections.EventCodeSigningKeyCreated, operation, reason, binding)
	if err != nil {
		return none, err
	}
	if !done {
		if err := s.makeKey(ctx, tenantID, principal, req.NewKeyID, keyID, old.Algorithm(), operation, approval); err != nil {
			return none, err
		}
	}
	if req.CAID != "" {
		if err := s.certifyNewKey(ctx, tenantID, principal, req, operation, idempotencyKey, issue); err != nil {
			return none, err
		}
	}
	why := strings.TrimSpace(req.Reason)
	if err := s.appendAndProject(ctx, tenantID, projections.EventCodeSigningKeyRetired, operation,
		projections.CodeSigningKeyRetired{KeyID: keyID, ReplacedBy: req.NewKeyID, Reason: why, RetiredBy: principal}); err != nil {
		return none, fmt.Errorf("codesign: close the old key: %w", err)
	}
	return s.keyStatus(ctx, tenantID, req.NewKeyID)
}

// certifyNewKey gets the new key of an exchange its certificate, under the approval that
// the exchange consumed.
func (s *servedCodeSigningService) certifyNewKey(ctx context.Context, tenantID, principal string, req api.CodeSigningKeyExchangeRequest,
	operation, idempotencyKey string, issue func(ctx context.Context, csrPEM string) (string, error),
) error {
	signer, err := s.codeSigningKey(tenantID, req.NewKeyID)
	if err != nil {
		return err
	}
	csrPEM, err := s.issuanceCSR(ctx, tenantID, principal, req.NewKeyID, req.CommonName, operation, nil, false, signer)
	if err != nil {
		return err
	}
	chainPEM, found, err := s.issuanceStep(ctx, tenantID, operation, "chain")
	if err != nil {
		return err
	}
	if !found {
		if chainPEM, err = issue(ctx, csrPEM); err != nil {
			return err
		}
		if err := s.recordIssuanceStep(ctx, tenantID, principal, req.NewKeyID, operation, "chain", chainPEM); err != nil {
			return err
		}
	}
	_, err = s.attachKeyCertificate(ctx, tenantID, principal, req.NewKeyID, chainPEM, idempotencyKey, true)
	return err
}
