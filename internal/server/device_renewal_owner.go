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

// acmeRenewsLeafKey carries the leaf that an ACME account held for the same names, from the ACME
// server to the recording of the new certificate.
type acmeRenewsLeafKey struct{}

// Only the served admission checks can establish continuity. A bearer token,
// a registration authority or an inventory search by name cannot do so.
type deviceRenewal struct {
	tenantID, protocol, caID, csrDigest string
	previousDER                         []byte
}

// optionalOwner is the owner reference for an ID that may be empty.
func optionalOwner(id string) *string {
	if id == "" {
		return nil
	}
	return &id
}

// renewedLeaf is the certificate that the admission checks of this enrollment proved it replaces,
// or nil when they proved none.
func renewedLeaf(ctx context.Context, tenant, protocol string, csr []byte) []byte {
	if previous, ok := ctx.Value(acmeRenewsLeafKey{}).([]byte); ok {
		return bytes.Clone(previous)
	}
	if proof, ok := ctx.Value(deviceRenewalKey{}).(deviceRenewal); ok &&
		proof.tenantID == tenant && proof.protocol == protocol && proof.csrDigest == crypto.SHA256Hex(csr) {
		return bytes.Clone(proof.previousDER)
	}
	return nil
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
		// An ACME account is proof of a renewal, but nothing there has to hold the older
		// certificate: it may have been removed from the inventory since.
		if proof.protocol == "acme" && (store.IsNotFound(err) || (err == nil && prior.Status == "revoked")) {
			_, err = p.orch.RecordCertificate(locked, tenant, cert)
			return err
		}
		if err != nil {
			return err
		}
		if prior.Status == "revoked" || !bytes.Equal(prior.CertificateDER, proof.previousDER) {
			return errors.New("server: renewal predecessor is unavailable")
		}
		if prior.OwnerID != nil {
			cert.OwnerID = prior.OwnerID
		}
		// The proof says that the same client renews: the predecessor is replaced now, not
		// when half of its life has passed.
		_, err = p.orch.RecordSuccessorCertificate(locked, tenant, cert, prior.ID)
		return err
	})
}
