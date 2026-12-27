// SPDX-License-Identifier: LicenseRef-trstctl-EE

package enterpriseauth

import "testing"

// TestM0029SAMLACSRefusesNonFormBody proves a SAML ACS POST that is not a
// urlencoded form (a cross-site text/plain form) never reaches verification.
func TestM0029SAMLACSRefusesNonFormBody(t *testing.T) {
	if !isSAMLFormContentType("application/x-www-form-urlencoded; charset=UTF-8") {
		t.Fatal("a urlencoded form was refused")
	}
	for _, ct := range []string{"", "text/plain", "application/json", "multipart/form-data; boundary=x"} {
		if isSAMLFormContentType(ct) {
			t.Errorf("content type %q was accepted", ct)
		}
	}
}
