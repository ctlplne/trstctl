// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// HeldKeyCSRSigner is the SignJobCSR call that carries this host's proof that it holds the
// key of the certificate it reported. keyAttestation is empty unless the new key is in a TPM.
type HeldKeyCSRSigner interface {
	SignJobCSRWithHeldKeyProof(ctx context.Context, jobID int64, attempt int, csrDER, keyAttestation []byte, proof transport.HeldKeyProof) (certPEM, chainPEM []byte, fingerprint string, err error)
}

// CanProveHeldKey reports whether this agent can read the one certificate file and key file
// that a connector's destination names, which the proof needs.
func CanProveHeldKey(connectorName string) bool {
	return SupportsPQCCertificatePredecessor(connectorName)
}

// heldKeyProof signs with the key file this job is about to replace. The key is read under
// the host profile's folders, never through a link, and wiped before this returns. The
// second result is the fixed report when there is no proof.
func heldKeyProof(profile connector.LocalOpsConfig, intent DeployIntent, jobID int64, attempt int, csrDER []byte) (transport.HeldKeyProof, string) {
	var none transport.HeldKeyProof
	var target HostTargetConfig
	if !CanProveHeldKey(intent.Connector) || json.Unmarshal(intent.TargetConfig, &target) != nil {
		return none, transport.HostHeldKeyUnsupportedDetail
	}
	certPEM, keyFile, err := readInstalledHostPredecessor(profile, intent.Connector, target)
	if err != nil {
		return none, transport.HostHeldKeyUnreadableDetail
	}
	defer secret.Wipe(keyFile)
	defer secret.Wipe(certPEM)
	certDER, err := certinfo.LeafDER(certPEM)
	if err != nil {
		return none, transport.HostHeldKeyUnreadableDetail
	}
	info, err := certinfo.Inspect(certDER)
	if err != nil {
		return none, transport.HostHeldKeyUnreadableDetail
	}
	if !sameHostRollbackFingerprint(info.SHA256Fingerprint, intent.HeldKey.CertificateSHA256) {
		return none, transport.HostHeldKeyChangedDetail
	}
	signature, err := crypto.SignHeldKeyProof(keyFile, certDER, transport.HeldKeyStatement(*intent.HeldKey, jobID, attempt, csrDER))
	switch {
	case errors.Is(err, crypto.ErrHeldKeyEncrypted):
		return none, transport.HostHeldKeyEncryptedDetail
	case errors.Is(err, crypto.ErrHeldKeyProof):
		return none, transport.HostHeldKeyNotHeldDetail
	case err != nil:
		return none, transport.HostHeldKeyUnreadableDetail
	}
	return transport.HeldKeyProof{CertificateDER: certDER, Signature: signature}, ""
}

// provingSigner sends one proof with the signing request it was made for.
type provingSigner struct {
	signer HeldKeyCSRSigner
	proof  transport.HeldKeyProof
}

func (s provingSigner) SignJobCSR(ctx context.Context, jobID int64, attempt int, csrDER []byte) ([]byte, []byte, string, error) {
	return s.signer.SignJobCSRWithHeldKeyProof(ctx, jobID, attempt, csrDER, nil, s.proof)
}

func (s provingSigner) SignJobCSRWithKeyAttestation(ctx context.Context, jobID int64, attempt int, csrDER, keyAttestation []byte) ([]byte, []byte, string, error) {
	return s.signer.SignJobCSRWithHeldKeyProof(ctx, jobID, attempt, csrDER, keyAttestation, s.proof)
}
