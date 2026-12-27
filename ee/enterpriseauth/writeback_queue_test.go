// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import "testing"

func TestLDAPWritebackAppliesOnlyToDirectoryMembersUnderTheTenantsBase(t *testing.T) {
	bases := map[string]string{"t1": "OU=People, DC=example, DC=test"}
	for _, tc := range []struct {
		tenant, subject string
		want            bool
	}{
		{"t1", "uid=ada,ou=people,dc=example,dc=test", true},
		{"t1", "uid=ada, OU=People, DC=example, DC=test", true},
		{"t1", "uid=ada,ou=services,dc=example,dc=test", false},
		{"t1", "ada@example.test", false},
		{"t2", "uid=ada,ou=people,dc=example,dc=test", false},
	} {
		if got := ldapWritebackApplies(bases, tc.tenant, tc.subject); got != tc.want {
			t.Errorf("ldapWritebackApplies(%s, %q) = %t, want %t", tc.tenant, tc.subject, got, tc.want)
		}
	}
}
