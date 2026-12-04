// SPDX-License-Identifier: BUSL-1.1

package accessrules

import (
	"slices"
	"testing"
)

// TestN0095RemainingMySQLCaseAndShellDirectory: MySQL identifiers are read
// without regard to case, a tracked `cd` completes a relative path, and the
// command find runs is examined.
func TestN0095RemainingMySQLCaseAndShellDirectory(t *testing.T) {
	for _, sql := range []string{"SELECT Authentication_String FROM mysql.user", "SELECT 1 FROM `mysql`.`USER`", "SELECT `Authentication_String` FROM t"} {
		if got := MySQLRiskCategories([]byte(sql)); !slices.Contains(got, RiskCredentialRead) {
			t.Errorf("%q = %v; want %s", sql, got, RiskCredentialRead)
		}
	}
	for _, tc := range []struct {
		raw, want string
	}{
		{"cd /etc; cat shadow", SSHRiskCredentialRead},
		{"cd /etc && cd ../etc && cat gshadow", SSHRiskCredentialRead},
		{"cd /var/log; rm auth.log", SSHRiskAuditTampering},
		{"cd /etc; cat hostname", ""},
		{"cd /tmp; cat shadow", ""},
		{"cd; cat shadow", ""},
		{"find /etc/shadow -exec cat {} ;", SSHRiskCredentialRead},
		{"find /srv -exec rm -rf {} ;", SSHRiskBulkDelete},
		{"find /srv -name x", ""},
	} {
		got, err := SSHRiskCategories([]byte(tc.raw))
		if err != nil || (tc.want == "") != (len(got) == 0) || (tc.want != "" && !slices.Contains(got, tc.want)) {
			t.Errorf("%q = %v, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}
