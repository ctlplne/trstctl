// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"slices"
	"strings"
)

// importedByAPerson reports whether a recording is a person's import. An event from before
// the field existed is one when it is an observation without an issuance key whose label is
// none that a host, a scan or a file of another tool records under.
func importedByAPerson(p CertificateRecorded) bool {
	if p.Imported {
		return true
	}
	return p.ObservationOnly && p.IssuanceIdempotencyKey == "" && p.Source != "" &&
		!slices.ContainsFunc([]string{"discovery:", "host-adopted:", "cloud-", "cbom:"}, func(prefix string) bool {
			return strings.HasPrefix(p.Source, prefix)
		})
}
