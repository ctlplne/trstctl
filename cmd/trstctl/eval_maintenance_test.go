// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestEvaluationMaintenanceExplainsPrerequisitesBeforeTouchingOutput(t *testing.T) {
	t.Chdir(t.TempDir())
	out := filepath.Join(t.TempDir(), "existing")
	if err := os.Mkdir(out, 0700); err != nil {
		t.Fatal(err)
	}
	// Fixture contains a directory and an ordinary placeholder file.
	// A refused command must leave the operator's existing destination alone.
	file := filepath.Join(out, "placeholder")
	fixture, err := os.OpenRoot(out)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := fixture.WriteFile("placeholder", []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	// Keep group read on both disposable entries so that a premature
	// permission change is observable even with a restrictive umask.
	if err := fixture.Chmod(".", 0750); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Chmod("placeholder", 0640); err != nil {
		t.Fatal(err)
	}
	beforeDir, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	beforeFile, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--backup", file}, {"--full-backup-dir", out}, {"--upgrade-preflight"}, {"--upgrade-preflight", "--upgrade-preflight-format", "json"}, {"--restore", file}, {"--full-restore-dir", out}} {
		t.Run(args[0], func(t *testing.T) {
			var stdout bytes.Buffer
			err := run(t.Context(), args, emptyEnv, &stdout, io.Discard)
			if err == nil || !strings.Contains(err.Error(), "bundled PostgreSQL") || !strings.Contains(err.Error(), "external PostgreSQL") || stdout.Len() != 0 {
				t.Errorf("expected bundled mode guidance on error and no stdout, got %v, %d bytes", err, stdout.Len())
			}
			for path, want := range map[string]os.FileInfo{out: beforeDir, file: beforeFile} {
				info, err := os.Stat(path)
				if err != nil || !os.SameFile(info, want) || info.Mode() != want.Mode() || info.Size() != want.Size() {
					t.Errorf("refused command changed %s", filepath.Base(path))
				}
			}
			if entries, err := os.ReadDir(out); err != nil || len(entries) != 1 {
				t.Errorf("output directory changed, %d entries, %v", len(entries), err)
			}
			if b, err := fixture.ReadFile("placeholder"); err != nil || string(b) != "unchanged" {
				t.Error("backup placeholder changed")
			}
		})
	}
}

func TestMaintenanceAvailabilityMatchesConfiguredStorage(t *testing.T) {
	cfg := config.Default()
	if msg := configSummary(cfg); !strings.Contains(msg, "bundled PostgreSQL") || !strings.Contains(msg, "--upgrade-preflight") || !strings.Contains(msg, "--full-backup-dir") {
		t.Error("bare startup omits evaluation maintenance limits")
	}
	cfg.Postgres.Mode = config.PostgresExternal
	if msg := configSummary(cfg); strings.Contains(msg, "--upgrade-preflight") || !strings.Contains(msg, "external NATS") {
		t.Error("external PostgreSQL permits preflight, but full backup also needs external NATS")
	}
	cfg.NATS.Mode = config.NATSExternal
	if msg := configSummary(cfg); strings.Contains(msg, "--upgrade-preflight") || strings.Contains(msg, "--full-backup-dir") {
		t.Error("configured external storage incorrectly reported as bundled")
	}
}

func TestRestoreHelpExplainsWhyAnEventLogCannotRecoverAnInstallation(t *testing.T) {
	var help bytes.Buffer
	_, printed, err := parseRootFlags([]string{"--help"}, &help)
	if err != nil || !printed {
		t.Fatalf("help failed: %v", err)
	}
	_, flags, ok := strings.Cut(help.String(), "  -restore string\n")
	if !ok {
		t.Fatal("the event-only restore command disappeared from help")
	}
	line, _, _ := strings.Cut(flags, "\n")
	if !strings.Contains(line, "refused") || !strings.Contains(line, "PostgreSQL") || !strings.Contains(line, "--full-restore-dir") {
		t.Fatalf("event-only recovery instructions: %q", line)
	}
}
