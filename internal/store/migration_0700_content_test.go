// SPDX-License-Identifier: BUSL-1.1

package store_test

import "testing"

// 0700 marks the certificates that a person imported. A host's report and a scan never count.
func TestMigration0700KeepsCertificatesAndMarksOnlyImports(t *testing.T) {
	for source, want := range map[string]string{"import": "true", "discovery:network": "null", "host-adopted:nginx": "null"} {
		addedColumnKeepsRows(t, 772, "certificates", "imported", want,
			`INSERT INTO certificates (id, tenant_id, subject, fingerprint, source)
			 VALUES ('66720000-0000-4000-8000-0000000000b1', $1, 'CN=retained', 'retained', '`+source+`')`)
	}
}
