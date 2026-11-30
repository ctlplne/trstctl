// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const valueDigestDomain = "trstctl.secret-sync.value-digest.v1"
const valueDigestPrefix = "hmac-sha256:"

type ValueDigestKey func(domain, material []byte) ([]byte, error)

// ValueDigest binds comparison evidence to one tenant and one durable job
// under a server-held key. It does not disclose a plaintext hash.
func ValueDigest(key ValueDigestKey, tenantID, jobID string, value []byte) (string, error) {
	if key == nil || strings.TrimSpace(tenantID) == "" || strings.TrimSpace(jobID) == "" {
		return "", errors.New("secret sync: value digest key, tenant and job are required")
	}
	material := make([]byte, 0, len(tenantID)+len(jobID)+len(value)+24)
	for _, part := range [][]byte{[]byte(tenantID), []byte(jobID), value} {
		var length [8]byte
		binary.BigEndian.PutUint64(length[:], uint64(len(part)))
		material = append(material, length[:]...)
		material = append(material, part...)
	}
	defer secret.Wipe(material)
	digest, err := key([]byte(valueDigestDomain), material)
	if err != nil {
		return "", err
	}
	defer secret.Wipe(digest)
	if len(digest) != 32 {
		return "", errors.New("secret sync: value digest key returned an invalid digest")
	}
	return valueDigestPrefix + hex.EncodeToString(digest), nil
}

// ValueMatchesDigest keeps retained legacy jobs readable while newly queued
// jobs use the keyed format.
func ValueMatchesDigest(key ValueDigestKey, tenantID, jobID string, value []byte, recorded string) (bool, error) {
	if strings.HasPrefix(recorded, valueDigestPrefix) {
		want, err := ValueDigest(key, tenantID, jobID, value)
		if err != nil {
			return false, err
		}
		return crypto.ConstantTimeEqual([]byte(recorded), []byte(want)), nil
	}
	if len(recorded) != 64 {
		return false, nil
	}
	return crypto.ConstantTimeEqual([]byte(recorded), []byte(crypto.SHA256Hex(value))), nil
}
