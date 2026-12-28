// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// HostAdoptedKeyPrefix begins the issuance key and the source of a certificate that a host
// found at the path where it installed ours.
const HostAdoptedKeyPrefix = "host-adopted:"

// IssuedHere reports whether trstctl signed the certificate or had it signed. A certificate
// that a host found on its disk, a scan saw or a person imported says nothing about who may
// have its names: whoever runs the host can have made it.
func (c Certificate) IssuedHere() bool {
	return c.IssuanceIdempotencyKey != "" && !strings.HasPrefix(c.IssuanceIdempotencyKey, HostAdoptedKeyPrefix)
}

// ApprovedNamesEvidence binds a request for approval to the certificate names that its
// approver reads.
func ApprovedNamesEvidence(names []string) string {
	sorted := make([]string, len(names))
	for i, name := range names {
		sorted[i] = strings.ToLower(name)
	}
	slices.Sort(sorted)
	return "certificate_names_sha256:" + crypto.SHA256Hex([]byte(strings.Join(slices.Compact(sorted), "\n")))
}

// ApprovesNames reports whether the approval was given for a certificate with exactly these
// names.
func (u OperationApprovalUse) ApprovesNames(names []string) bool {
	return len(names) > 0 && slices.Contains(u.EvidenceRefs, ApprovedNamesEvidence(names))
}
