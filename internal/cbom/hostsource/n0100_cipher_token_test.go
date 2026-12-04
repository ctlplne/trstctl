// SPDX-License-Identifier: BUSL-1.1

package hostsource_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cbom/hostsource"
)

// N0100: only a cipher-name-shaped token after a cipher directive is reported.
func TestN0100CipherDirectiveReportsOnlyCipherShapedTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nginx.conf")
	conf := "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256 /etc/shadow-line;db_password=hunter2\n"
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := hostsource.New(path).WithAllowedRoots(filepath.Dir(path)).Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		if f.Cipher != "" && f.Cipher != "ECDHE-RSA-AES128-GCM-SHA256" {
			t.Fatalf("reported non-cipher token %q", f.Cipher)
		}
	}
}
