// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"os"
	"path/filepath"
	"testing"
)

// One random base64 secret in sixty-four begins with a slash. Only a value that names a
// file is a path and stays in the output that is shown.
func TestASecretThatBeginsWithASlashIsTakenOut(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"DB_PASSWORD": "/Zm9vYmFy+c2VjcmV0", "PASSWORD_FILE": file} // #nosec G101 -- a made-up value that has to be taken out (CWE-798)
	got := withoutOwnSecrets("failed with /Zm9vYmFy+c2VjcmV0 and "+file, LocalAction{Env: env})
	if want := "failed with [redacted] and " + file; got != want {
		t.Errorf("shown: %q, want %q", got, want)
	}
}
