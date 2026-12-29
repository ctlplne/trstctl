// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
)

// The complete list of the installation's own root carries a scope only while it covers one
// of several organizations. A scoped list is what LibreSSL refuses for the root itself.
func TestBuiltInRootCompleteListIsUnscopedWhileOneOrganizationUsesIt(t *testing.T) {
	root := &revocationService{fullCRLURLs: func(string) []string { return []string{"http://status.example.test/crl/t.crl"} }}
	one := true
	root.wholeFullList = func() bool { return one }
	if scope, ruled := root.completeListScope("t"); !ruled || len(scope) != 0 {
		t.Fatalf("one organization: scope %v %v, want an unscoped complete list", scope, ruled)
	}
	one = false
	if scope, ruled := root.completeListScope("t"); !ruled || len(scope) != 1 {
		t.Fatalf("several organizations: scope %v %v, want the list's own address", scope, ruled)
	}
}
