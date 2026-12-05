// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
)

// A durable lifecycle delivery owns one signing operation. Keep its original
// outbox key, including on redelivery; an attempt number is never an operation ID.
type leafCommand struct {
	tenantID string
	key      string
	idem     *orchestrator.Idempotency
	slot     string
}

type leafCommandContextKey struct{}

func withLeafCommand(ctx context.Context, idem *orchestrator.Idempotency, tenantID, key string) context.Context {
	return context.WithValue(ctx, leafCommandContextKey{}, leafCommand{tenantID: tenantID, key: key, idem: idem})
}

func withLeafSlot(ctx context.Context, slot string) context.Context {
	command, ok := ctx.Value(leafCommandContextKey{}).(leafCommand)
	if !ok {
		return ctx
	}
	command.slot = slot
	return context.WithValue(ctx, leafCommandContextKey{}, command)
}

// The fixed-width public slot digest separates each predecessor in a bulk
// renewal. The remaining suffix is the original outbox key for retention.
func (c leafCommand) preparationKey(prefix string) string {
	return prefix + crypto.SHA256Hex([]byte(c.slot)) + ":" + c.key
}

type journaledLeafSigner interface {
	crypto.DigestSigner
	SignDigestForOperation(string, []byte, crypto.SignOptions) ([]byte, error)
}

type leafOperationSigner struct {
	journaledLeafSigner
	operationID string
	// approval names the tenant and authenticated principal for a
	// dual-control key's approval authority (M0012).
	approval crypto.SignApproval
}

// newLeafOperationSigner binds a durable leaf signature to its operation and
// to the tenant and principal the approval authority is shown.
func newLeafOperationSigner(ctx context.Context, signer journaledLeafSigner, tenantID, operationID string) leafOperationSigner {
	approval := crypto.SignApproval{TenantID: tenantID, OperationID: operationID}
	if actor, ok := events.ActorFromContext(ctx); ok {
		approval.Principal = actor.Subject
	}
	return leafOperationSigner{journaledLeafSigner: signer, operationID: operationID, approval: approval}
}

func (s leafOperationSigner) SignDigest(digest []byte, opts crypto.SignOptions) ([]byte, error) {
	return s.SignDigestForOperation(s.operationID, digest, opts)
}

// SignDigestOfMessage keeps the to-be-signed body with the digest on its way
// to a signer whose approval authority reads it (crypto.MessageDigestSigner).
func (s leafOperationSigner) SignDigestOfMessage(message, digest []byte, opts crypto.SignOptions) ([]byte, error) {
	if aware, ok := s.journaledLeafSigner.(crypto.ApprovalDigestSigner); ok {
		approval := s.approval
		approval.OperationID = s.operationID
		return aware.SignDigestOfMessageWithApproval(approval, message, digest, opts)
	}
	if aware, ok := s.journaledLeafSigner.(interface {
		SignDigestOfMessageForOperation(string, []byte, []byte, crypto.SignOptions) ([]byte, error)
	}); ok {
		return aware.SignDigestOfMessageForOperation(s.operationID, message, digest, opts)
	}
	return s.SignDigestForOperation(s.operationID, digest, opts)
}

// Retain the public template before crossing the signer boundary. A lost reply
// or a failed certificate.recorded append then asks the persistent signer for
// precisely the same digest and receives precisely the same signature. These
// are receiver bookkeeping records, not a replacement for certificate events.
func signLifecycleLeaf(ctx context.Context, caDER []byte, signer crypto.DigestSigner, csr []byte, ttl time.Duration, profile crypto.LeafProfile) (crypto.IssuedLeaf, error) {
	if _, durable := ctx.Value(leafCommandContextKey{}).(leafCommand); !durable {
		return crypto.SignLeafFromCSRWithValidity(caDER, signer, csr, ttl, profile)
	}
	return signLifecycleLeafUsing(ctx, caDER, signer, csr, ttl, profile, crypto.SignLeafFromCSRWithPreparation)
}

// signSubjectLifecycleLeaf selects only after possession checks. Its selected
// signer still receives the retained template and operation-bound CA signer;
// selecting a subject algorithm never bypasses durable issuance bookkeeping.
func signSubjectLifecycleLeaf(ctx context.Context, caDER []byte, signer crypto.DigestSigner, csr []byte, ttl time.Duration, profile crypto.LeafProfile,
	parser LicensedCSRParser, inspector LicensedCSRInspector, preparedSigner PreparedSubjectLeafSigner,
) (crypto.IssuedLeaf, error) {
	_, pqc, err := inspectSubjectCSR(csr, parser, inspector)
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	if !pqc {
		return signLifecycleLeaf(ctx, caDER, signer, csr, ttl, profile)
	}
	if preparedSigner == nil {
		return crypto.IssuedLeaf{}, errors.New("server: requested subject algorithm has no prepared signer; no algorithm was substituted")
	}
	return signLifecycleLeafUsing(ctx, caDER, signer, csr, ttl, profile, preparedSigner)
}

func signLifecycleLeafUsing(ctx context.Context, caDER []byte, signer crypto.DigestSigner, csr []byte, ttl time.Duration, profile crypto.LeafProfile, issue PreparedSubjectLeafSigner) (crypto.IssuedLeaf, error) {
	command, durable := ctx.Value(leafCommandContextKey{}).(leafCommand)
	if !durable {
		prepared, err := crypto.NewLeafPreparation()
		if err != nil {
			return crypto.IssuedLeaf{}, err
		}
		return issue(caDER, signer, csr, ttl, profile, prepared)
	}
	journal, ok := signer.(journaledLeafSigner)
	if !ok || command.idem == nil || command.tenantID == "" || command.key == "" {
		return crypto.IssuedLeaf{}, errors.New("server: lifecycle issuance requires a durable signing operation")
	}
	binding, err := json.Marshal(struct {
		Issuer  []byte
		CSR     []byte
		TTL     time.Duration
		Profile crypto.LeafProfile
	}{caDER, csr, ttl, profile})
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	preparedJSON, err := command.idem.DoBound(ctx, command.tenantID, command.preparationKey("leaf-template:v1:"), crypto.SHA256Hex(binding), func(context.Context) ([]byte, error) {
		prepared, err := crypto.NewLeafPreparation()
		if err != nil {
			return nil, err
		}
		return json.Marshal(prepared)
	})
	defer secret.Wipe(preparedJSON)
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	var prepared crypto.LeafPreparation
	if err := json.Unmarshal(preparedJSON, &prepared); err != nil {
		return crypto.IssuedLeaf{}, errors.New("server: retained leaf template is invalid")
	}
	operation, err := json.Marshal([]string{"lifecycle-leaf-v1", command.tenantID, command.key, command.slot})
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	return issue(caDER, newLeafOperationSigner(ctx, journal, command.tenantID, crypto.SHA256Hex(operation)), csr, ttl, profile, prepared)
}
