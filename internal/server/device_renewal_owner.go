// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

type deviceRenewalKey struct{}

// Only the served admission checks can establish continuity. A bearer token,
// a registration authority or an inventory search by name cannot do so.
type deviceRenewal struct {
	tenantID, protocol, caID, csrDigest string
	previousDER                         []byte
}

func withDeviceRenewal(ctx context.Context, tenant, protocol, caID string, previous, csr []byte) context.Context {
	return context.WithValue(ctx, deviceRenewalKey{}, deviceRenewal{
		tenantID: tenant, protocol: protocol, caID: caID, csrDigest: crypto.SHA256Hex(csr), previousDER: bytes.Clone(previous),
	})
}

// A direct renewal establishes responsibility only. It does not prove that
// the device installed the replacement or stopped serving the older leaf.
func (p *protocolIssuer) recordEnrollmentCertificate(ctx context.Context, tenant string, csr []byte, cert store.Certificate) error {
	proof, ok := ctx.Value(deviceRenewalKey{}).(deviceRenewal)
	if !ok {
		_, err := p.orch.RecordCertificate(ctx, tenant, cert)
		return err
	}
	if proof.tenantID != tenant || proof.protocol != cert.EnrollmentProtocol || proof.caID == "" || proof.caID != cert.CAID || proof.csrDigest != crypto.SHA256Hex(csr) {
		return errors.New("server: renewal proof does not match enrollment")
	}
	// CMP may legitimately narrow names. That is a new identity for
	// accountability even if the client was authorized to request it.
	if !crypto.SameEnrollmentIdentity(proof.previousDER, cert.CertificateDER) {
		_, err := p.orch.RecordCertificate(ctx, tenant, cert)
		return err
	}
	fingerprint := crypto.SHA256Hex(proof.previousDER)
	// Use the same lock as AssignOwnership. A handoff while the signer was
	// running must be reflected in the new certificate's original event.
	return p.store.WithProjectionLock(ctx, func(locked context.Context) error {
		prior, err := p.store.GetCertificateByFingerprint(locked, tenant, fingerprint)
		if err != nil {
			return err
		}
		if prior.Status == "revoked" || !bytes.Equal(prior.CertificateDER, proof.previousDER) {
			return errors.New("server: renewal predecessor is unavailable")
		}
		cert.OwnerID = prior.OwnerID
		_, err = p.orch.RecordCertificate(locked, tenant, cert)
		return err
	})
}
