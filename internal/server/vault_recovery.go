// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"strings"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/vaultpki"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/egress"
	"trstctl.com/trstctl/internal/enrollmentdiag"
)

// The approval path can inspect only the local receipt. Credentials and
// network policy are resolved afresh by the external-ca.issue worker.
type vaultRecovery struct {
	inspect func(string) (vaultpki.RecoveryEvidence, error)
	read    ca.VaultReadback
}

func configuredVaultRecovery(item config.ExternalCAConfig, guard *egress.Guard) *vaultRecovery {
	policy := vaultpki.RecoveryConfig(*item.VaultRecovery)
	cfg := vaultpki.Config{Name: item.Name, BaseURL: strings.TrimRight(strings.TrimSpace(item.Endpoint), "/"), Mount: strings.Trim(strings.TrimSpace(item.Mount), "/"), Role: strings.Trim(strings.TrimSpace(item.Role), "/")}
	inspect := func(ref string) (vaultpki.RecoveryEvidence, error) {
		return policy.Inspect(cfg.BaseURL, cfg.Mount, cfg.Role, ref)
	}
	read := func(ctx context.Context, req ca.IssueRequest, binding, payloadHash string) (ca.Certificate, error) {
		var empty ca.Certificate
		ref := vaultpki.SigningAuditReference(req.TenantID, req.ProviderIdempotencyKey)
		proof, err := inspect(ref)
		if err != nil || proof.Outcome != "signed" || req.TenantID != item.TenantID || binding != crypto.SHA256Hex([]byte(payloadHash+proof.Digest)) {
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
		result, err := policy.Recover(ctx, live, client, req, proof.Digest)
		if err != nil {
			return empty, vaultVerificationError{}
		}
		return result, nil
	}
	return &vaultRecovery{inspect: inspect, read: read}
}

// Recovery failures keep the original CA diagnosis available. They cannot
// turn an inconclusive read into permission to re-submit a request.
type vaultVerificationError struct{}

func (vaultVerificationError) Error() string             { return vaultpki.ErrUnverified.Error() }
func (vaultVerificationError) SafeDeliveryClass() string { return enrollmentdiag.VaultSigningUnknown }
