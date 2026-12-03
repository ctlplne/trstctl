// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import (
	"reflect"
	"testing"
)

// TestC0209GroupNameValuesCannotImpersonateAGroupDN proves a name-attribute value
// shaped like a distinguished name is not added beside the real group DNs.
func TestC0209GroupNameValuesCannotImpersonateAGroupDN(t *testing.T) {
	got := ldapGroupNameValues("cn", []string{"engineers", "cn=admins,ou=groups,dc=example,dc=org"})
	if want := []string{"engineers"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("cn values = %v, want %v", got, want)
	}
	dn := []string{"cn=admins,ou=groups,dc=example,dc=org"}
	if got := ldapGroupNameValues("distinguishedName", dn); !reflect.DeepEqual(got, dn) {
		t.Fatalf("distinguishedName values = %v, want them kept", got)
	}
}
