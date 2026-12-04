// SPDX-License-Identifier: BUSL-1.1

package api

import "testing"

// TestC0345MigrationAssessDoesNotLookUpUnreadableSecrets proves a secret the
// caller may not read is never fetched, so its version cannot reach the plan.
func TestC0345MigrationAssessDoesNotLookUpUnreadableSecrets(t *testing.T) {
	lookups := 0
	get := func(string) (int, error) { lookups++; return 7, nil }
	version, found, err := existingSecretVersion("prod/db", func(string) (bool, error) { return false, nil }, get)
	if err != nil || found || version != 0 || lookups != 0 {
		t.Fatalf("unreadable secret: version=%d found=%v lookups=%d err=%v", version, found, lookups, err)
	}
	version, found, err = existingSecretVersion("dev/db", func(string) (bool, error) { return true, nil }, get)
	if err != nil || !found || version != 7 || lookups != 1 {
		t.Fatalf("readable secret: version=%d found=%v lookups=%d err=%v", version, found, lookups, err)
	}
}
