// SPDX-License-Identifier: LicenseRef-trstctl-EE

package azurekv

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/cloudhttp"
	"trstctl.com/trstctl/internal/crypto"
)

// ProofRetryAt classifies a failed possession challenge, never a failed
// certificate signature. Permission and signature failures are terminal.
func (b *Backend) ProofRetryAt(err error) (time.Time, bool) {
	var status *cloudhttp.StatusError
	if errors.As(err, &status) {
		switch status.StatusCode {
		case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			// As in the ticket outbox, bound an untrusted provider delay.
			limit := time.Now().Add(15 * time.Minute)
			if status.RetryAfter.After(limit) {
				return limit, true
			}
			return status.RetryAfter, true
		}
		return time.Time{}, false
	}
	var op *net.OpError
	if errors.As(err, &op) || errors.Is(err, net.ErrClosed) {
		return time.Time{}, true
	}
	var timeout interface{ Timeout() bool }
	return time.Time{}, errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout())
}

// ResumeKeyProof looks up only the version recorded in the signer.
func (b *Backend) ResumeKeyProof(ctx context.Context, tenant string, ref crypto.KeyRef) (crypto.Signer, error) {
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return nil, err
	}
	var resource keyResponse
	if err := b.call(ctx, http.MethodGet, keyPath(name, version), nil, &resource); err != nil {
		return nil, err
	}
	if _, _, err := b.keyIdentity(resource.Key.Kid, name, version); err != nil {
		return nil, err
	}
	if tenant == "" || resource.Tags[tenantTagKey] != tenant || !containsString(resource.Key.KeyOps, "sign") {
		return nil, errors.New("azure-key-vault: pending key lost its tenant tag or signing permission")
	}
	pub, err := b.publicKey(ctx, name, version, ref.Algorithm, resource, tenant)
	if err != nil {
		return nil, err
	}
	return &kvSigner{b: b, name: name, version: version, alg: ref.Algorithm, pub: pub}, nil
}

// DiscardKeyProof rolls back an operation-owned key that never became
// active. Azure deletes by name. Refuse cleanup when the latest version,
// tenant tag or public key has changed since creation.
func (b *Backend) DiscardKeyProof(ctx context.Context, tenant string, ref crypto.KeyRef, expected []byte) error {
	name, version, err := b.keyIdentity(ref.ID, "", "")
	if err != nil {
		return err
	}
	var resource keyResponse
	if err := b.call(ctx, http.MethodGet, keyPath(name, ""), nil, &resource); err != nil {
		if isAzureStatus(err, http.StatusNotFound) {
			return nil
		}
		return err
	}
	if resource.Key.Kid == "" || tenant == "" || resource.Tags[tenantTagKey] != tenant {
		return errors.New("azure-key-vault: pending key cleanup needs an exact tenant and version")
	}
	if _, _, err := b.keyIdentity(resource.Key.Kid, name, version); err != nil {
		return err
	}
	pub, err := b.publicKey(ctx, name, version, ref.Algorithm, resource, tenant)
	if err != nil {
		return err
	}
	if !bytes.Equal(pub.DER, expected) {
		return errors.New("azure-key-vault: pending key changed before cleanup")
	}
	if err := b.ZeroizeKey(ctx, ref); err != nil {
		return err
	}
	exists, _, err := b.azureKeyState(ctx, name, "")
	if err != nil {
		return err
	}
	if exists {
		return errors.New("azure-key-vault: pending key remained active after deletion")
	}
	return nil
}

// ProofAllocationID names a single deterministic create target, including
// the original vault. Its version becomes known only after a successful read.
func (b *Backend) ProofAllocationID(operation string, source crypto.KeyRef) string {
	kind := "generate"
	if source.ID != "" {
		kind = "rotate"
	}
	return b.vaultURL + keyPath(azureOperationKeyName(kind, operation, source.ID, source.Algorithm), "")
}

// ConfirmProofAbsent reconciles a lost create reply on terminal cancellation.
// A name match alone is insufficient authority to delete any key.
func (b *Backend) ConfirmProofAbsent(ctx context.Context, operation string, source crypto.KeyRef) error {
	ctx, cancel := b.opContext(ctx)
	defer cancel()
	kind := "generate"
	if source.ID != "" {
		kind = "rotate"
	}
	name := azureOperationKeyName(kind, operation, source.ID, source.Algorithm)
	var resource keyResponse
	err := b.call(ctx, http.MethodGet, keyPath(name, ""), nil, &resource)
	if isAzureStatus(err, http.StatusNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("azure-key-vault: unconfirmed key exists, reconcile before closing")
}
