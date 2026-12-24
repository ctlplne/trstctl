// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"encoding/pem"
	"slices"
	"strings"
)

// earlierLeafOfAccount is the leaf that the account of order o received for the same
// identifiers in its latest earlier order. The account proves that one client asks again,
// whatever the age of the certificate, so a name that two devices share does not mix them up:
// each device has its own account. It returns nil when the account holds no such leaf.
func (s *Server) earlierLeafOfAccount(o *order) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	wanted := slices.Sorted(slices.Values(o.domains))
	var latest *order
	for _, candidate := range s.orders {
		if candidate == nil || candidate.id == o.id || candidate.accountURL != o.accountURL || candidate.status != statusValid ||
			candidate.certID == "" || candidate.identType != o.identType || !slices.Equal(slices.Sorted(slices.Values(candidate.domains)), wanted) {
			continue
		}
		if latest == nil || candidate.createdAt.After(latest.createdAt) {
			latest = candidate
		}
	}
	if latest == nil {
		return nil
	}
	leaf, _ := pem.Decode(s.certs[latest.certID])
	if leaf == nil || !strings.EqualFold(leaf.Type, "CERTIFICATE") {
		return nil
	}
	return leaf.Bytes
}
