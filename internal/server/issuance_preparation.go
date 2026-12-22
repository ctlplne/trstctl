// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// A durable lifecycle delivery owns one signing operation. Keep its original
// outbox key, including on redelivery; an attempt number is never an operation ID.
type leafCommand struct {
	tenantID string
	key      string
	idem     *orchestrator.Idempotency
	slot     string
	// recorded reports whether this command's certificate with that serial is
	// in the inventory.
	recorded func(ctx context.Context, serial string) (bool, error)
}

type leafCommandContextKey struct{}

func withLeafCommand(ctx context.Context, idem *orchestrator.Idempotency, tenantID, key string) context.Context {
	return context.WithValue(ctx, leafCommandContextKey{}, leafCommand{tenantID: tenantID, key: key, idem: idem})
}

// withLeafCommand binds ctx to a command whose certificate is recorded under
// issuanceKey.
func (d *issuanceDispatcher) withLeafCommand(ctx context.Context, tenantID, key, issuanceKey string) context.Context {
	return context.WithValue(ctx, leafCommandContextKey{}, leafCommand{tenantID: tenantID, key: key, idem: d.idem,
		recorded: func(ctx context.Context, serial string) (bool, error) {
			return d.store.IssuedCertificateRecorded(ctx, tenantID, issuanceKey, serial)
		}})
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
	command, prepared, err := command.leafTemplate(ctx, crypto.SHA256Hex(binding), ttl, profile, time.Now())
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	operation, err := json.Marshal([]string{"lifecycle-leaf-v1", command.tenantID, command.key, command.slot})
	if err != nil {
		return crypto.IssuedLeaf{}, err
	}
	return issue(caDER, newLeafOperationSigner(ctx, journal, command.tenantID, crypto.SHA256Hex(operation)), csr, ttl, profile, prepared)
}

// leafTemplate returns the retained template this command signs with, and the
// command narrowed to the signing operation that template belongs to.
//
// The first template is kept so that a lost reply asks the signer for exactly
// the certificate it already signed. It also fixes the certificate's dates: a
// command retried after a long signer or network outage would otherwise sign a
// certificate that is close to expiry or past it, and its host would install
// it. So a template is used while its certificate is worth having, or once that
// certificate is in the inventory, where it stays this command's only one. An
// older template that was never recorded gave nobody a certificate; the command
// then moves to a new template under a new signing operation.
//
// Later templates are kept per window of the first one's length. The previous
// window's is preferred while it is usable, so a retry does not change template
// just because a window ended.
func (c leafCommand) leafTemplate(ctx context.Context, binding string, ttl time.Duration, profile crypto.LeafProfile, now time.Time) (leafCommand, crypto.LeafPreparation, error) {
	first, err := c.retainLeafTemplate(ctx, binding, now)
	if err != nil {
		return c, first, err
	}
	usable, err := c.leafTemplateUsable(ctx, first, ttl, profile, now)
	if err != nil || usable {
		return c, first, err
	}
	window := int64(now.Sub(first.ValidityAnchor) / first.ReuseWindow(ttl, profile))
	if window > 1 {
		previous := c.inWindow(window - 1)
		template, found, err := previous.retainedLeafTemplate(ctx, binding)
		if err != nil {
			return c, template, err
		}
		if found {
			if usable, err = previous.leafTemplateUsable(ctx, template, ttl, profile, now); err != nil || usable {
				return previous, template, err
			}
		}
	}
	current := c.inWindow(window)
	template, err := current.retainLeafTemplate(ctx, binding, now)
	return current, template, err
}

func (c leafCommand) inWindow(window int64) leafCommand {
	c.slot += "#" + strconv.FormatInt(window, 10)
	return c
}

func (c leafCommand) leafTemplateUsable(ctx context.Context, template crypto.LeafPreparation, ttl time.Duration, profile crypto.LeafProfile, now time.Time) (bool, error) {
	reuse := template.ReuseWindow(ttl, profile)
	if reuse <= 0 || now.Sub(template.ValidityAnchor) < reuse {
		return true, nil
	}
	if c.recorded == nil {
		return false, nil
	}
	return c.recorded(ctx, template.SerialHex())
}

const leafTemplatePrefix = "leaf-template:v1:"

// retainLeafTemplate returns the template kept for this operation, keeping a
// new one dated now first when there is none.
func (c leafCommand) retainLeafTemplate(ctx context.Context, binding string, now time.Time) (crypto.LeafPreparation, error) {
	raw, err := c.idem.Retain(store.FlushHere(ctx), c.tenantID, c.preparationKey(leafTemplatePrefix), binding, func(context.Context) ([]byte, error) {
		prepared, err := crypto.NewLeafPreparation()
		if err != nil {
			return nil, err
		}
		prepared.ValidityAnchor = now.UTC().Truncate(time.Microsecond)
		return json.Marshal(prepared)
	})
	defer secret.Wipe(raw)
	if err != nil {
		return crypto.LeafPreparation{}, err
	}
	return decodeLeafTemplate(raw)
}

func (c leafCommand) retainedLeafTemplate(ctx context.Context, binding string) (crypto.LeafPreparation, bool, error) {
	raw, found, err := c.idem.LookupBound(ctx, c.tenantID, c.preparationKey(leafTemplatePrefix), binding)
	defer secret.Wipe(raw)
	if err != nil || !found {
		return crypto.LeafPreparation{}, false, err
	}
	prepared, err := decodeLeafTemplate(raw)
	return prepared, err == nil, err
}

func decodeLeafTemplate(raw []byte) (crypto.LeafPreparation, error) {
	var prepared crypto.LeafPreparation
	if err := json.Unmarshal(raw, &prepared); err != nil || prepared.ValidityAnchor.IsZero() {
		return crypto.LeafPreparation{}, errors.New("server: retained leaf template is invalid")
	}
	return prepared, nil
}
