// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"strconv"
	"strings"
)

// CertificateName is what a notice calls a certificate: its subject, or, for one that
// carries its names only as alternative names, the first name and how many more there are.
func CertificateName(subject string, sans []string) string {
	if strings.TrimSpace(subject) != "" || len(sans) == 0 {
		return subject
	}
	switch more := len(sans) - 1; more {
	case 0:
		return sans[0]
	case 1:
		return sans[0] + " and 1 more name"
	default:
		return sans[0] + " and " + strconv.Itoa(more) + " more names"
	}
}
