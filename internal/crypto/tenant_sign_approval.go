// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Tenant sign approval (zero-trust operator mode).
//
// The dual-control token in signauth.go is a MAC under one secret per
// deployment: whoever can check a token can also mint one, the token names no
// tenant and it never expires. That is enough to keep a socket-level attacker
// from signing arbitrary bytes. It is not enough for a tenant whose control
// plane is run by someone else, because the party running the control plane
// and the signer's authorizer holds everything needed to issue in the tenant's
// name.
//
// A tenant sign approval is a signature, not a MAC. The tenant keeps the
// approver private key on its own side; the signer holds only the public key,
// pinned from a file on the signer host. An approval commits to the tenant,
// the exact signing tuple (the same bytes the dual-control token commits to,
// so it authorizes one to-be-signed object), an expiry and a single-use nonce.
// The signer can check an approval and cannot make one.

// TenantSignApprovalMaxLifetime is the longest an approval may be valid for.
// An approval is made for one signature the control plane is about to request;
// minutes are enough, and a short life bounds what a captured approval is worth.
const TenantSignApprovalMaxLifetime = 10 * time.Minute

const (
	tenantSignApprovalVersion    = 1
	tenantSignApprovalNonceSize  = 16
	tenantSignApprovalHeaderSize = 1 + 8 + tenantSignApprovalNonceSize
	// An ECDSA P-384 signature in ASN.1 is at most 104 bytes.
	tenantSignApprovalMaxSignature = 128
)

// ErrTenantSignApproval is returned for an approval that is malformed, expired,
// valid for too long, or not signed by a pinned approver over this exact intent.
var ErrTenantSignApproval = errors.New("crypto: tenant sign approval is not valid for this signing request")

func tenantSignApprovalMessage(tenantID string, intent SignIntent, notAfterUnix int64, nonce []byte) []byte {
	const domain = "trstctl/tenant-sign-approval/v1\x00"
	out := append([]byte(nil), domain...)
	out = appendLenPrefixed(out, []byte(tenantID))
	out = appendLenPrefixed(out, intent.canonicalBytes())
	var when [8]byte
	binary.BigEndian.PutUint64(when[:], uint64(notAfterUnix)) // #nosec G115 -- a Unix time checked positive by the caller (CWE-190)
	out = append(out, when[:]...)
	return appendLenPrefixed(out, nonce)
}

// SignTenantSignApproval makes the approval a tenant's approver gives for one
// signature. approver is the tenant-held ECDSA key (P-256 or P-384); it is a
// DigestSigner, so the key can stay in a TPM, an HSM or a KMS on the tenant's
// side. The nonce is fresh random bytes, so two approvals for the same object
// are still distinct and each can be used once.
func SignTenantSignApproval(approver DigestSigner, tenantID string, intent SignIntent, notAfter time.Time) ([]byte, error) {
	if approver == nil || !tenantSignApproverAlgorithm(approver.Algorithm()) {
		return nil, errors.New("crypto: a tenant sign approver key must be ECDSA P-256 or P-384")
	}
	if tenantID == "" || intent.KeyHandle == "" || len(intent.Digest) == 0 || notAfter.Unix() <= 0 {
		return nil, errors.New("crypto: a tenant sign approval needs a tenant, a key handle, a digest and an expiry")
	}
	nonce, err := RandomBytes(tenantSignApprovalNonceSize)
	if err != nil {
		return nil, err
	}
	digest, err := Digest(SHA256, tenantSignApprovalMessage(tenantID, intent, notAfter.Unix(), nonce))
	if err != nil {
		return nil, err
	}
	signature, err := approver.SignDigest(digest, SignOptions{Hash: SHA256})
	if err != nil {
		return nil, fmt.Errorf("crypto: sign tenant approval: %w", err)
	}
	if len(signature) == 0 || len(signature) > tenantSignApprovalMaxSignature {
		return nil, errors.New("crypto: tenant approver produced a signature of an unexpected size")
	}
	wire := make([]byte, 0, tenantSignApprovalHeaderSize+len(signature))
	wire = append(wire, tenantSignApprovalVersion)
	var when [8]byte
	binary.BigEndian.PutUint64(when[:], uint64(notAfter.Unix())) // #nosec G115 -- checked positive above (CWE-190)
	wire = append(wire, when[:]...)
	wire = append(wire, nonce...)
	return append(wire, signature...), nil
}

func tenantSignApproverAlgorithm(algorithm Algorithm) bool {
	return algorithm == ECDSAP256 || algorithm == ECDSAP384
}

// VerifyTenantSignApproval checks approval against the approver public keys
// pinned for tenantID. It returns the approval's nonce and expiry so the
// caller can refuse a second use until the approval has expired. It does not
// track nonces itself.
func VerifyTenantSignApproval(approvers []PublicKey, tenantID string, intent SignIntent, approval []byte, now time.Time) (nonce []byte, notAfter time.Time, err error) {
	nonce, notAfter, err = verifyTenantSignApprovalSignature(approvers, tenantID, intent, approval)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !now.Before(notAfter) || notAfter.Sub(now) > TenantSignApprovalMaxLifetime {
		return nil, time.Time{}, ErrTenantSignApproval
	}
	return nonce, notAfter, nil
}

// verifyTenantSignApprovalSignature checks everything about an approval but
// its freshness: the form, and that a pinned approver signed it over this
// tenant and intent.
func verifyTenantSignApprovalSignature(approvers []PublicKey, tenantID string, intent SignIntent, approval []byte) (nonce []byte, notAfter time.Time, err error) {
	if len(approvers) == 0 || tenantID == "" {
		return nil, time.Time{}, ErrTenantSignApproval
	}
	if len(approval) <= tenantSignApprovalHeaderSize || len(approval) > tenantSignApprovalHeaderSize+tenantSignApprovalMaxSignature ||
		approval[0] != tenantSignApprovalVersion {
		return nil, time.Time{}, ErrTenantSignApproval
	}
	rawWhen := binary.BigEndian.Uint64(approval[1:9])
	if rawWhen == 0 || rawWhen > 1<<62 {
		return nil, time.Time{}, ErrTenantSignApproval
	}
	notAfter = time.Unix(int64(rawWhen), 0) // #nosec G115 -- bounded above (CWE-190)
	nonce = append([]byte(nil), approval[9:tenantSignApprovalHeaderSize]...)
	signature := approval[tenantSignApprovalHeaderSize:]
	message := tenantSignApprovalMessage(tenantID, intent, notAfter.Unix(), nonce)
	for _, key := range approvers {
		if tenantSignApproverAlgorithm(key.Algorithm) && Verify(key, message, signature, SignOptions{Hash: SHA256}) == nil {
			return nonce, notAfter, nil
		}
	}
	return nil, time.Time{}, ErrTenantSignApproval
}

// ParseTenantSignApprovers reads the approver public keys a signer pins for
// one tenant: one or more PEM "PUBLIC KEY" blocks, each an ECDSA P-256 or
// P-384 key. Any other content is an error, so a damaged file cannot leave a
// tenant with a narrower or an empty approver set by accident.
func ParseTenantSignApprovers(pemBytes []byte) ([]PublicKey, error) {
	keys, err := parsePublicKeyPEMBlocks(pemBytes)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("crypto: the approver file holds no public key")
	}
	for _, key := range keys {
		if !tenantSignApproverAlgorithm(key.Algorithm) {
			return nil, fmt.Errorf("crypto: a tenant sign approver key must be ECDSA P-256 or P-384, not %q", key.Algorithm)
		}
	}
	return keys, nil
}

func parsePublicKeyPEMBlocks(pemBytes []byte) ([]PublicKey, error) {
	var keys []PublicKey
	rest := bytes.TrimSpace(pemBytes)
	for len(rest) != 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN PUBLIC KEY-----")) {
			return nil, errors.New("crypto: expected only PUBLIC KEY PEM blocks")
		}
		block, after := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("crypto: malformed PUBLIC KEY PEM block")
		}
		key, err := ParsePublicKeyPEM(pem.EncodeToMemory(block))
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
		rest = bytes.TrimSpace(after)
	}
	return keys, nil
}
