// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/kms/tpm"
)

// hostMaterialError is a refusal of what a job brought, before any file changes. The reason is a
// fixed sentence, so the agent can put it into its records; the cause stays with the caller.
type hostMaterialError struct {
	reason string
	cause  error
}

func (e *hostMaterialError) Error() string {
	if e.cause == nil {
		return "relay: " + e.reason
	}
	return "relay: " + e.reason + ": " + e.cause.Error()
}

func (e *hostMaterialError) Unwrap() error { return e.cause }

func refusedMaterial(reason string, cause error) error {
	return &hostMaterialError{reason: reason, cause: cause}
}

// MaterialTenantSignReceipt is the redeemed item holding the receipt of the
// tenant's approval of the delivered certificate (zero-trust operator mode).
const MaterialTenantSignReceipt = "credential.tenant_sign_receipt"

// validateHostMaterial runs before any host connector writes or network calls.
// The job's bytes are data only after their certificate, key and advertised
// identity agree. The returned key must be destroyed after connector.Run.
func validateHostMaterial(profile connector.LocalOpsConfig, intent DeployIntent, material Material) ([]byte, *secret.Buffer, error) {
	leafRaw := material["credential.cert_pem"]
	if len(leafRaw) == 0 {
		return nil, nil, refusedMaterial("the job brought no certificate", nil)
	}
	leaf, err := certinfo.NormalizePublicCertificatePEM(leafRaw)
	if err != nil {
		return nil, nil, refusedMaterial("the certificate cannot be read; it must contain only X.509 PEM blocks", nil)
	}
	info, err := certinfo.Inspect(leaf)
	if err != nil {
		return nil, nil, refusedMaterial("the certificate cannot be read", nil)
	}
	if !sameHostRollbackFingerprint(info.SHA256Fingerprint, intent.Fingerprint) {
		return nil, nil, refusedMaterial("this is not the certificate of this job; its fingerprint is another", nil)
	}
	serving := leaf
	if chainRaw := material["credential.chain_pem"]; len(chainRaw) != 0 {
		chain, err := certinfo.NormalizePublicCertificatePEM(chainRaw)
		if err != nil {
			return nil, nil, refusedMaterial("the certificate chain cannot be read", nil)
		}
		serving = append(serving, chain...)
	}
	// The host's own rule comes before any key handling or write: the chain
	// must lead to a root this host pins and name only what this host allows.
	// The fingerprint above came with the job, so it proves the bytes match
	// the job, not that the job is one this host's owner would accept.
	if profile.CertificateTrust != nil {
		if err := crypto.CheckDeliveredLeaf(serving, deliveredLeafPolicy(profile.CertificateTrust), time.Now()); err != nil {
			return nil, nil, refusedMaterial("refused by this host's certificate_trust", err)
		}
		// With a tenant approver pinned, the certificate must also come with
		// the tenant's own approval of it. A certificate the tenant's CA key
		// signed by any route the tenant did not approve has none.
		if err := checkTenantSignReceipt(profile.CertificateTrust, leaf, material[MaterialTenantSignReceipt]); err != nil {
			return nil, nil, refusedMaterial("refused by this host's certificate_trust", err)
		}
	}
	keyRaw := material["credential.key_pem"]
	if len(keyRaw) == 0 {
		return nil, nil, refusedMaterial("the job brought no private key", nil)
	}
	var key *secret.Buffer
	var keySPKI string
	if intent.KeyCustody == HostKeyCustodyTPM {
		if !bytes.HasPrefix(bytes.TrimSpace(keyRaw), []byte("-----BEGIN "+"TSS2 PRIVATE KEY-----")) || len(keyRaw) > 128<<10 || profile.HostKeyTPM == nil {
			return nil, nil, refusedMaterial("the job needs a key of this host's TPM, and the host profile names no TPM", nil)
		}
		parent, public, private, err := tpm.DecodeTSS2PrivateKey(keyRaw)
		if err != nil {
			return nil, nil, refusedMaterial("the TPM key file cannot be read", err)
		}
		defer secret.Wipe(public)
		defer secret.Wipe(private)
		canonical, err := tpm.EncodeTSS2PrivateKey(parent, public, private)
		if err != nil {
			return nil, nil, err
		}
		defer secret.Wipe(canonical)
		key, err = secret.NewFrom(canonical)
		if err != nil {
			return nil, nil, err
		}
		hostTPM, err := openHostKeyTPM(*profile.HostKeyTPM)
		if err != nil {
			key.Destroy()
			return nil, nil, refusedMaterial("this host's TPM could not be opened", err)
		}
		defer hostTPM.Close()
		publicDER, err := hostTPM.device.HostKeyPublicDER(key.Bytes())
		if err != nil {
			key.Destroy()
			return nil, nil, refusedMaterial("this host's TPM does not know the key", err)
		}
		keySPKI = crypto.SHA256Hex(publicDER)
	} else {
		var keyInfo crypto.PrivateKeyInfo
		key, keyInfo, err = crypto.NormalizeDeploymentPrivateKeyPEM(keyRaw)
		if err != nil {
			return nil, nil, refusedMaterial("the private key cannot be read, or is of a kind that this agent does not know", err)
		}
		keySPKI = keyInfo.FingerprintSHA256
	}
	if !strings.EqualFold(keySPKI, info.SPKISHA256) {
		key.Destroy()
		return nil, nil, refusedMaterial("the private key does not belong to the certificate", nil)
	}
	return serving, key, nil
}

// tenantSignReceiptFetchTimeout bounds the one question a host asks the
// control plane before it installs a certificate under tenant approval.
const tenantSignReceiptFetchTimeout = 30 * time.Second

// checkTenantSignReceipt applies the profile's tenant-approval rule. The
// receipt comes with the material or is fetched over the agent channel; in
// both cases the control plane supplied it, so it counts only after it
// verifies under an approver key this host pins.
func checkTenantSignReceipt(trust *connector.CertificateTrustConfig, leafPEM, receipt []byte) error {
	policy := deliveredLeafPolicy(trust)
	if !policy.RequiresTenantApproval() {
		return nil
	}
	if len(receipt) == 0 && trust.FetchReceipt != nil {
		ctx, cancel := context.WithTimeout(context.Background(), tenantSignReceiptFetchTimeout)
		defer cancel()
		fetched, err := trust.FetchReceipt(ctx, leafPEM)
		if err != nil {
			return fmt.Errorf("the receipt of the tenant's approval could not be fetched: %w", err)
		}
		receipt = fetched
	}
	return crypto.CheckDeliveredLeafReceipt(leafPEM, policy, receipt)
}
