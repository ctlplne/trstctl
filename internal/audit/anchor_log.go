// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"errors"

	"trstctl.com/trstctl/internal/crypto/jose"
)

// ErrUnsupportedArtifact refuses a signing request for any other artifact.
var ErrUnsupportedArtifact = errors.New("audit: the service signs only anchor log heads and ordered rollout records through this path")

// SignArtifact signs an anchor log head (A148) or the record of an ordered
// rollout run with the audit export key, each under its own artifact domain so
// neither can be read as an export bundle.
func (s *Service) SignArtifact(kind string, payload []byte) (string, error) {
	if s.signer == nil {
		return "", ErrMissingSigner
	}
	if kind != jose.ArtifactAuditAnchorLog && kind != jose.ArtifactOrderedRolloutRecord {
		return "", ErrUnsupportedArtifact
	}
	return s.signer.SignArtifact(kind, payload)
}
