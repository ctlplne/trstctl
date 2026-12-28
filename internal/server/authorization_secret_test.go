// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// An approval authority guards nothing when the control plane can read the
// secret that the signer trusts, so it does not start like that.
func TestControlPlaneDoesNotStartWhileItCanReadTheAuthorizationSecret(t *testing.T) {
	for _, where := range []string{"signer.auth_secret_file", "beside the KEK", "beside the authority's folder"} {
		t.Run(where, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.Default()
			cfg.Postgres.Mode, cfg.Postgres.DSN = config.PostgresExternal, "postgres://nobody@127.0.0.1:1/none?sslmode=disable"
			cfg.Signer.Mode = config.SignerExternal
			cfg.Signer.AllowCoResidentAuthorizer = false
			cfg.Signer.AuthSecretFile = filepath.Join(dir, "unused", "sign-auth.bin")
			cfg.Secrets.KEKFile = filepath.Join(dir, "keys", "kek.bin")
			cfg.Signer.Authority = config.SignerAuthority{
				Addresses: []string{"127.0.0.1:1"}, CertFile: filepath.Join(dir, "etc", "authority-client", "client.crt"),
			}
			if err := CheckAuthorizationSecretOutOfReach(cfg); err != nil {
				t.Fatalf("there is no secret to read: %v", err)
			}
			secret := map[string]string{
				"signer.auth_secret_file":       cfg.Signer.AuthSecretFile,
				"beside the KEK":                filepath.Join(dir, "keys", "sign-auth.bin"),
				"beside the authority's folder": filepath.Join(dir, "etc", "sign-auth.bin"),
			}[where]
			if err := os.MkdirAll(filepath.Dir(secret), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(secret, []byte("not a real secret, only a file that opens"), 0o600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := Run(ctx, cfg); err == nil || !strings.Contains(err.Error(), "can read the signer's authorization secret") || !strings.Contains(err.Error(), secret) {
				t.Fatalf("the control plane started, or stopped for another reason: %v", err)
			}
			// Without an authority the setting has its own rules, and a child
			// signer runs as the same account: that one is named as evaluation.
			cfg.Signer.Mode = config.SignerChild
			if err := CheckAuthorizationSecretOutOfReach(cfg); err != nil {
				t.Fatalf("child signer: %v", err)
			}
			cfg.Signer.Mode, cfg.Signer.Authority = config.SignerExternal, config.SignerAuthority{}
			if err := CheckAuthorizationSecretOutOfReach(cfg); err != nil {
				t.Fatalf("no authority: %v", err)
			}
		})
	}
}
