// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantseal"
)

// withTenantCipher keeps one tenant-domain lease in the context so a complete
// request or worker delivery can hold the shared cross-replica fence while
// nested helpers seal/open individual values without acquiring a second lease.
func withTenantCipher(
	ctx context.Context,
	access tenantseal.Access,
	legacy seal.KeyWrapper,
	tenantID string,
	fn func(context.Context, tenantseal.Cipher) error,
) error {
	if fn == nil {
		return errors.New("server: tenant cipher callback is required")
	}
	if cipher, _, ok := tenantseal.HeldCipher(ctx, tenantID); ok {
		return fn(ctx, cipher)
	}
	if access != nil {
		return access.WithTenant(ctx, tenantID, func(cipher tenantseal.Cipher) error {
			held, end := tenantseal.HoldCipher(ctx, access, tenantID, cipher)
			defer end()
			return fn(held, cipher)
		})
	}
	if legacy == nil {
		return errors.New("server: tenant cryptographic access is not configured")
	}
	return fn(ctx, legacyTenantCipher{wrapper: legacy})
}

func sealTenantValue(ctx context.Context, access tenantseal.Access, legacy seal.KeyWrapper, tenantID string, plaintext, aad []byte) ([]byte, error) {
	var sealed []byte
	err := withTenantCipher(ctx, access, legacy, tenantID, func(_ context.Context, cipher tenantseal.Cipher) (err error) {
		sealed, err = cipher.Seal(plaintext, aad)
		return err
	})
	if err != nil {
		secret.Wipe(sealed)
		return nil, err
	}
	return sealed, nil
}

func openTenantValue(ctx context.Context, access tenantseal.Access, legacy seal.KeyWrapper, tenantID string, container, aad []byte) ([]byte, error) {
	var plaintext []byte
	err := withTenantCipher(ctx, access, legacy, tenantID, func(_ context.Context, cipher tenantseal.Cipher) (err error) {
		plaintext, err = cipher.Open(container, aad)
		return err
	})
	if err != nil {
		secret.Wipe(plaintext)
		return nil, err
	}
	return plaintext, nil
}

type legacyTenantCipher struct{ wrapper seal.KeyWrapper }

func (c legacyTenantCipher) Seal(plaintext, aad []byte) ([]byte, error) {
	return seal.Seal(c.wrapper, plaintext, aad)
}

func (c legacyTenantCipher) Open(container, aad []byte) ([]byte, error) {
	return seal.Open(c.wrapper, container, aad)
}

// transitTenantSealer seals each tenant's shared transit keyring (A125) under
// the tenant's key domain, or the deployment KEK for a tenant that has not
// migrated, the same way every other tenant-owned sealed value is protected.
type transitTenantSealer struct {
	access tenantseal.Access
	legacy seal.KeyWrapper
}

func (t transitTenantSealer) WithTenantKeyringAccess(ctx context.Context, tenantID string,
	fn func(context.Context) error) error {
	return withTenantCipher(ctx, t.access, t.legacy, tenantID,
		func(held context.Context, _ tenantseal.Cipher) error { return fn(held) })
}

func (t transitTenantSealer) SealTenantKeyring(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error) {
	return sealTenantValue(ctx, t.access, t.legacy, tenantID, plaintext, aad)
}

func (t transitTenantSealer) OpenTenantKeyring(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
	return openTenantValue(ctx, t.access, t.legacy, tenantID, sealed, aad)
}

// tenantCryptoAvailable takes the tenant's cipher and gives it back. A seal or
// custody outage defers the delivery without spending an attempt.
func tenantCryptoAvailable(ctx context.Context, access tenantseal.Access, legacy seal.KeyWrapper, tenantID string) error {
	if access == nil {
		return nil // no tenant has cryptography of its own to seal
	}
	err := withTenantCipher(ctx, access, legacy, tenantID, func(context.Context, tenantseal.Cipher) error { return nil })
	if _, unavailable := tenantseal.StatusOf(err); unavailable {
		return orchestrator.DeferDelivery(err)
	}
	return err
}
