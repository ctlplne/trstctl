// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// A missing external DSN is a deterministic stop at the datastore boundary.
// No connection or migration can run if the startup check regresses.
func TestStartupChecksConfiguredPathsBeforeOpeningPostgres(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*config.Config, string)
	}{
		{"secrets.kek_file", func(c *config.Config, p string) { c.Secrets.KEKFile = p }},
		{"signer.auth_secret_file", func(c *config.Config, p string) { c.Signer.AuthSecretFile = p }},
		{"secrets.auth_secret_file", func(c *config.Config, p string) { c.Secrets.EnableAPI = true; c.Secrets.AuthSecretFile = p }},
		{"auth.session_secret_file", func(c *config.Config, p string) { c.Auth.Local.Enabled = true; c.Auth.SessionSecretFile = p }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			cfg := config.Default()
			cfg.Postgres.Mode = config.PostgresExternal
			cfg.Postgres.DSN = ""
			if err := os.WriteFile("file-instead-of-directory", []byte("fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			tc.set(cfg, filepath.Join("file-instead-of-directory", "nested", "material"))
			err := Run(t.Context(), cfg)
			if err == nil || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("expected path error identifying %s before opening database, got %v", tc.name, err)
			}
			if _, err := os.Stat("data"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("preflight created local state: %v", err)
			}
			tc.set(cfg, filepath.Join("private", "nested", "file"))
			err = Run(t.Context(), cfg)
			if err == nil || !strings.Contains(err.Error(), "external Postgres requires a DSN") {
				t.Fatalf("safe new directory should pass preflight and reach the database configuration check, got %v", err)
			}
			if _, err := os.Stat("private"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("preflight created a directory: %v", err)
			}
		})
	}
}
