// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"bytes"
	"context"
	"io/fs"
	"path/filepath"

	"trstctl.com/trstctl/internal/agent/decoy"
	cryptoboundary "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/safefile"
)

// SourcePrivateKey is the agent inventory source for private-key-material
// discovery. It reports metadata only; key bytes never leave the host.
const SourcePrivateKey = "private-key"

// The agent writes these names into its reports and the control plane reads them back:
// a certificate file and its key file are one site only while both sides agree.
const (
	FindingKindPrivateKey = "private_key"
	// MetadataSPKI is the public key of a certificate finding. A key finding carries the
	// same value as its fingerprint.
	MetadataSPKI = "spki_sha256"
)

const maxPrivateKeyFileSize = 1 << 20

// LockedKeyRiskReason says why an encrypted key file is rated below a plain one.
const LockedKeyRiskReason = "needs its passphrase"

// PrivateKeyRisk rates a key file. Whoever reads a plain file holds the key; an encrypted one
// also needs its passphrase, so it rates lower. A weak key rates higher either way.
func PrivateKeyRisk(weak, encrypted bool) int {
	risk := 85
	if weak {
		risk = 95
	}
	if encrypted {
		risk -= 25
	}
	return risk
}

// PrivateKeyFound is a metadata-only finding for private-key material. The
// fingerprint is derived from the public key when the key is parseable.
type PrivateKeyFound struct {
	Source           string
	Location         string
	Format           string
	Algorithm        cryptoboundary.Algorithm
	Fingerprint      string
	FingerprintBasis string
	Encrypted        bool
	Restricted       bool
	// WeakReasons rates the key weak whatever its algorithm (an RSA modulus
	// below 2048 bits, a small curve, a structural weakness); empty when sound.
	WeakReasons []string
	Metadata    map[string]string
}

// PrivateKeySource walks filesystem roots and classifies private-key material.
type PrivateKeySource struct {
	roots   []string
	maxSize int64
}

// NewPrivateKeySource discovers private-key files under the given roots.
func NewPrivateKeySource(roots ...string) *PrivateKeySource {
	return &PrivateKeySource{roots: roots, maxSize: maxPrivateKeyFileSize}
}

// Kind names the source.
func (s *PrivateKeySource) Kind() string { return SourcePrivateKey }

// Discover locates private-key material and returns classification metadata only.
func (s *PrivateKeySource) Discover(ctx context.Context) ([]PrivateKeyFound, error) {
	out, _, err := s.Scan(ctx)
	return out, err
}

// Scan is Discover with what the scan covered: only a scan that read every file
// can prove that a key is gone.
func (s *PrivateKeySource) Scan(ctx context.Context) ([]PrivateKeyFound, FilesystemCoverage, error) {
	var out []PrivateKeyFound
	var coverage FilesystemCoverage
	roots, err := coveredRoots(s.roots, &coverage)
	if err != nil {
		return nil, coverage, err
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				coverage.unreadable(path)
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if decoy.Is(path) {
				return nil // the agent's own decoy (Q6-O1): never opened
			}
			fi, ierr := d.Info()
			if ierr != nil {
				coverage.unreadable(path)
				return nil
			}
			if !fi.Mode().IsRegular() {
				return nil
			}
			data, rerr := safefile.ReadRegularPath(ctx, path, s.maxSize)
			if rerr != nil {
				coverage.unreadable(path)
				return nil
			}
			info, perr := cryptoboundary.InspectPrivateKey(data)
			if perr != nil && bytes.Contains(data, []byte("PRIVATE KEY-----")) {
				coverage.Malformed++
			}
			secret.Wipe(data)
			if perr != nil {
				return nil
			}
			restricted, metadata := privateKeyPermissionState(path, fi)
			out = append(out, PrivateKeyFound{
				Source:           SourcePrivateKey,
				Location:         path,
				Format:           info.Format,
				Algorithm:        info.Algorithm,
				Fingerprint:      info.FingerprintSHA256,
				FingerprintBasis: info.FingerprintBasis,
				Encrypted:        info.Encrypted,
				Restricted:       restricted,
				WeakReasons:      info.WeakReasons,
				Metadata:         metadata,
			})
			return nil
		})
		if err != nil {
			return out, coverage, err
		}
	}
	coverage.Scope = coverageScope(roots)
	return out, coverage, ctx.Err()
}
