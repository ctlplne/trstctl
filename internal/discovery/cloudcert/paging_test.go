// SPDX-License-Identifier: BUSL-1.1

package cloudcert

import "testing"

// N0158: the page guard stops a provider that pages without end.
func TestN0158PageGuardBounds(t *testing.T) {
	var g PageGuard
	if err := g.Next(1, "a"); err != nil {
		t.Fatal(err)
	}
	if err := g.Next(1, "a"); err == nil {
		t.Fatal("a repeated token was allowed")
	}
	var pages PageGuard
	var err error
	for i := 0; i <= MaxPages+1 && err == nil; i++ {
		err = pages.Next(0, "")
	}
	if err == nil {
		t.Fatal("pages past the bound were allowed")
	}
	var items PageGuard
	if err := items.Next(MaxItems+1, ""); err == nil {
		t.Fatal("items past the bound were allowed")
	}
}
