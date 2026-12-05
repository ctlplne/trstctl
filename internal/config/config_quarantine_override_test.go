// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// N0054: each quarantine override key names the key id an override presents and
// the public key file it must verify under; an id is listed once.
func TestReconcileQuarantineOverrideKeysValidateN0054(t *testing.T) {
	c := Default()
	c.Reconcile.QuarantineOverrideKeys = []ReconcileOverrideKey{
		{KeyID: "ops-a", PublicKeyFile: "/etc/trstctl/a.pem"},
		{KeyID: "ops-b", PublicKeyFile: "/etc/trstctl/b.pem"},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("valid override keys refused: %v", err)
	}
	for name, tc := range map[string]struct {
		keys []ReconcileOverrideKey
		want string
	}{
		"no key id":    {[]ReconcileOverrideKey{{PublicKeyFile: "/etc/a.pem"}}, "key_id is required"},
		"no file":      {[]ReconcileOverrideKey{{KeyID: "ops-a"}}, "public_key_file is required"},
		"listed twice": {[]ReconcileOverrideKey{{KeyID: "ops-a", PublicKeyFile: "/a"}, {KeyID: " ops-a", PublicKeyFile: "/b"}}, "listed twice"},
	} {
		c := Default()
		c.Reconcile.QuarantineOverrideKeys = tc.keys
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}
