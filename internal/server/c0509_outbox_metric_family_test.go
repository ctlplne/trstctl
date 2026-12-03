// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// C0509: secret-sync target IDs never become a metric label value.
func TestC0509SecretSyncDestinationFoldsToFamily(t *testing.T) {
	for _, d := range []string{"secret.sync.prod-vault-eu", "secret.sync.acme/payments", "unknown.thing.x"} {
		got := outboxMetricDestination(d)
		if got != "secret" && got != "other" {
			t.Fatalf("%q -> %q", d, got)
		}
	}
}
