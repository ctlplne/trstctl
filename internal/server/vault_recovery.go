// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/store"
)

// The approval path can inspect only the local receipt. Credentials and
// network policy are resolved afresh by the external-ca.issue worker.
type vaultRecovery struct {
	inspect    func(string) (vaultpki.RecoveryEvidence, error)
	read       ca.VaultReadback
	readSecond ca.VaultReadback
	verify     ca.VaultRefusalCheck
}

func configuredVaultRecovery(item config.ExternalCAConfig, guard *egress.Guard) *vaultRecovery {
	policy := vaultpki.RecoveryConfig(*item.VaultRecovery)
	cfg := vaultpki.Config{Name: item.Name, BaseURL: strings.TrimRight(strings.TrimSpace(item.Endpoint), "/"), Mount: strings.Trim(strings.TrimSpace(item.Mount), "/"), Role: strings.Trim(strings.TrimSpace(item.Role), "/")}
	inspect := func(ref string) (vaultpki.RecoveryEvidence, error) {
		return policy.Inspect(cfg.BaseURL, cfg.Mount, cfg.Role, ref)
	}
	check := func(ctx context.Context, req ca.IssueRequest, binding, payloadHash, kind string) (ca.Certificate, error) {
		outcome := "signed"
		if kind == store.VaultRefusalReceipt {
			outcome = "refused"
		}
		var empty ca.Certificate
		ref := vaultpki.SigningAuditReference(req.TenantID, req.ProviderIdempotencyKey)
		proof, err := inspect(ref)
		if err != nil || proof.Outcome != outcome || req.TenantID != item.TenantID || binding != store.VaultRecoveryBinding(kind, payloadHash, proof.Digest) {
			return empty, vaultVerificationError{}
		}
		client, cleanup, err := externalCAHTTPClient(cfg.BaseURL, item.Network, guard)
		if err != nil {
			return empty, vaultVerificationError{}
		}
		defer cleanup()
		defer client.CloseIdleConnections()
		var credentials externalCASecretSet
		defer credentials.Destroy()
		live := cfg
		live.Token, err = credentials.Load(item.BearerTokenRef)
		if err != nil {
			return empty, vaultVerificationError{}
		}
		live.DefaultTTL, err = item.DefaultTTLDuration()
		if err != nil {
			return empty, vaultVerificationError{}
		}
		if kind == store.VaultRefusalReceipt {
			if err := policy.VerifyRefusal(ctx, live, client, req, proof.Digest); err != nil {
				return empty, vaultVerificationError{}
			}
			return empty, nil
		}
		result, err := policy.Recover(ctx, live, client, req, proof.Digest)
		if err != nil {
			return empty, vaultVerificationError{}
		}
		return result, nil
	}
	reader := func(kind string) ca.VaultReadback {
		return func(ctx context.Context, req ca.IssueRequest, binding, payloadHash string) (ca.Certificate, error) {
			return check(ctx, req, binding, payloadHash, kind)
		}
	}
	verify := func(ctx context.Context, req ca.IssueRequest, binding, payloadHash string) error {
		_, err := check(ctx, req, binding, payloadHash, store.VaultRefusalReceipt)
		return err
	}
	return &vaultRecovery{inspect: inspect, read: reader(store.VaultSignedReceipt), readSecond: reader(store.VaultSecondReceipt), verify: verify}
}

// A missing receipt or unavailable audit device is not a signing failure.
// Leave it unclassified so the outbox preserves the original issuer diagnosis.
// Only a subsequent signing call can report a different signing result.
type vaultVerificationError struct{}

func (vaultVerificationError) Error() string { return vaultpki.ErrUnverified.Error() }
