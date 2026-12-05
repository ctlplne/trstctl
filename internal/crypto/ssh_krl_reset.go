// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// SSH KRL reset (C0463).
//
// A host never replaces its installed KRL with one that stops revoking
// something. That is what makes a mistaken adoption permanent: neither the
// control plane nor a host will take a narrower list. A reset is the one way
// back. It is a signature, made with a key the fleet's owner keeps away from
// the control plane, over the exact set of revocations hosts may stop
// enforcing (the "release list", itself an OpenSSH KRL). A host pins the
// public key in a file its own operator controls, so a control plane that is
// compromised, or run by someone else, can serve a reset and cannot make one.

// SSHKRLResetMaxLifetime is the longest a reset may be valid for. A host that
// stays offline past it needs a freshly signed reset; a captured reset stops
// working instead of releasing the same entries forever.
const SSHKRLResetMaxLifetime = 90 * 24 * time.Hour

const (
	sshKRLResetVersion    = 1
	sshKRLResetDigestSize = 32
	sshKRLResetHeaderSize = 1 + 8 + sshKRLResetDigestSize
	// An ECDSA P-384 signature in ASN.1 is at most 104 bytes.
	sshKRLResetMaxSignature = 128
)

// ErrSSHKRLReset is returned for a reset that is malformed, expired, valid
// for too long, or not signed by a pinned key for this tenant.
var ErrSSHKRLReset = errors.New("crypto: SSH KRL reset is not valid")

func sshKRLResetMessage(tenantID string, releaseSHA256 []byte, notAfterUnix int64) []byte {
	const domain = "trstctl/ssh-krl-reset/v1\x00"
	out := append([]byte(nil), domain...)
	out = appendLenPrefixed(out, []byte(tenantID))
	out = appendLenPrefixed(out, releaseSHA256)
	var when [8]byte
	binary.BigEndian.PutUint64(when[:], uint64(notAfterUnix)) // #nosec G115 -- a Unix time checked positive by the caller (CWE-190)
	return append(out, when[:]...)
}

// SignSSHKRLReset signs a reset for one tenant's SSH KRL. releaseSHA256 is the
// SHA-256 of the release list: the OpenSSH KRL holding exactly the
// revocations hosts may stop enforcing. signer is an ECDSA P-256 or P-384
// key; it is a DigestSigner, so the key can stay in an HSM or a KMS.
func SignSSHKRLReset(signer DigestSigner, tenantID string, releaseSHA256 []byte, notAfter time.Time) ([]byte, error) {
	if signer == nil || !tenantSignApproverAlgorithm(signer.Algorithm()) {
		return nil, errors.New("crypto: an SSH KRL reset key must be ECDSA P-256 or P-384")
	}
	if tenantID == "" || len(releaseSHA256) != sshKRLResetDigestSize || notAfter.Unix() <= 0 {
		return nil, errors.New("crypto: an SSH KRL reset needs a tenant, the release list's SHA-256 and an expiry")
	}
	digest, err := Digest(SHA256, sshKRLResetMessage(tenantID, releaseSHA256, notAfter.Unix()))
	if err != nil {
		return nil, err
	}
	signature, err := signer.SignDigest(digest, SignOptions{Hash: SHA256})
	if err != nil {
		return nil, fmt.Errorf("crypto: sign SSH KRL reset: %w", err)
	}
	if len(signature) == 0 || len(signature) > sshKRLResetMaxSignature {
		return nil, errors.New("crypto: the reset key produced a signature of an unexpected size")
	}
	wire := make([]byte, 0, sshKRLResetHeaderSize+len(signature))
	wire = append(wire, sshKRLResetVersion)
	var when [8]byte
	binary.BigEndian.PutUint64(when[:], uint64(notAfter.Unix())) // #nosec G115 -- checked positive above (CWE-190)
	wire = append(wire, when[:]...)
	wire = append(wire, releaseSHA256...)
	return append(wire, signature...), nil
}

// VerifySSHKRLReset checks reset against the keys pinned for tenantID and
// returns the SHA-256 of the release list it covers and when it lapses. The
// caller still has to hold the release list to that digest.
func VerifySSHKRLReset(keys []PublicKey, tenantID string, reset []byte, now time.Time) (releaseSHA256 []byte, notAfter time.Time, err error) {
	if len(keys) == 0 || tenantID == "" {
		return nil, time.Time{}, ErrSSHKRLReset
	}
	if len(reset) <= sshKRLResetHeaderSize || len(reset) > sshKRLResetHeaderSize+sshKRLResetMaxSignature || reset[0] != sshKRLResetVersion {
		return nil, time.Time{}, ErrSSHKRLReset
	}
	rawWhen := binary.BigEndian.Uint64(reset[1:9])
	if rawWhen == 0 || rawWhen > 1<<62 {
		return nil, time.Time{}, ErrSSHKRLReset
	}
	notAfter = time.Unix(int64(rawWhen), 0) // #nosec G115 -- bounded above (CWE-190)
	if !now.Before(notAfter) || notAfter.Sub(now) > SSHKRLResetMaxLifetime {
		return nil, time.Time{}, ErrSSHKRLReset
	}
	releaseSHA256 = append([]byte(nil), reset[9:sshKRLResetHeaderSize]...)
	signature := reset[sshKRLResetHeaderSize:]
	message := sshKRLResetMessage(tenantID, releaseSHA256, notAfter.Unix())
	for _, key := range keys {
		if tenantSignApproverAlgorithm(key.Algorithm) && Verify(key, message, signature, SignOptions{Hash: SHA256}) == nil {
			return releaseSHA256, notAfter, nil
		}
	}
	return nil, time.Time{}, ErrSSHKRLReset
}

// ParseSSHKRLResetKeys reads the reset public keys a host or a control plane
// pins: one or more PEM "PUBLIC KEY" blocks, each an ECDSA P-256 or P-384
// key. Any other content is an error.
func ParseSSHKRLResetKeys(pemBytes []byte) ([]PublicKey, error) {
	keys, err := parsePublicKeyPEMBlocks(pemBytes)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("crypto: the SSH KRL reset key file holds no public key")
	}
	for _, key := range keys {
		if !tenantSignApproverAlgorithm(key.Algorithm) {
			return nil, fmt.Errorf("crypto: an SSH KRL reset key must be ECDSA P-256 or P-384, not %q", key.Algorithm)
		}
	}
	return keys, nil
}
