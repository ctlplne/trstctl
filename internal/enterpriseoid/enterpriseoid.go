// SPDX-License-Identifier: BUSL-1.1

// Package enterpriseoid holds every object identifier trstctl assigns itself.
//
// An OID is unique only inside a registered block. Arc is that block, and it
// is the single place the number appears: the registered number replaces the
// placeholder here and every identifier below follows. A certificate issued
// earlier keeps the identifiers it was issued with, so the swap happens once,
// before identifiers are relied on outside test deployments (C0404).
package enterpriseoid

import (
	"strconv"
	"strings"
)

// Arc is the enterprise block all trstctl identifiers sit under. It is a
// placeholder until the IANA Private Enterprise Number is assigned.
const Arc = "1.3.6.1.4.1.59551"

const (
	// DefaultCertificatePolicy is the certificate policy written when an
	// operator configures none.
	DefaultCertificatePolicy = Arc + ".1.1"
	// TSAPolicy is the default RFC 3161 timestamp policy.
	TSAPolicy = Arc + ".2.1"
	// HybridLeafExtension identifies the hybrid post-quantum leaf extension.
	HybridLeafExtension = Arc + ".2.2"
	// AuthorityEpochExtension identifies the succession authority-epoch
	// extension on a leaf.
	AuthorityEpochExtension = Arc + ".2.27"
)

// Ints returns a dotted identifier as its integer arcs, the form ASN.1
// encoders take. It panics on a malformed identifier: every caller passes a
// constant from this package.
func Ints(dotted string) []int {
	parts := strings.Split(dotted, ".")
	out := make([]int, len(parts))
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			panic("enterpriseoid: malformed identifier " + dotted)
		}
		out[i] = n
	}
	return out
}
