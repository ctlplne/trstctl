// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func pinnedVersionShellFixture() string {
	return "#!/bin/sh\nif [ \"${1:-}\" = version ]; then\nprintf '%s\\n' " +
		shellQuoteForTest(strings.TrimPrefix(GitleaksPinnedVersion, "v")) + "\nexit 0\nfi\n"
}

func versionProbeFixture(t *testing.T, reply string, status int, hang bool) (string, string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "gitleaks")
	marker := filepath.Join(t.TempDir(), "input-scan-ran")
	probe := "printf '%s' " + shellQuoteForTest(reply) + "\nexit " + strconv.Itoa(status) + "\n"
	if hang {
		probe = "exec sleep 30\n"
	}
	script := "#!/bin/sh\nset -eu\nif [ \"${1:-}\" = version ]; then\n" + probe + "fi\n" +
		"printf ran > " + shellQuoteForTest(marker) + "\n" +
		"while [ \"$#\" -gt 0 ]; do\nif [ \"$1\" = --report-path ]; then shift; printf '[]\\n' > \"$1\"; exit 0; fi\nshift\ndone\nexit 2\n"
	writeScannerFixture(t, bin, script)
	return bin, marker
}

func TestServedGitleaksRefusesUnprovedVersionBeforeInputScan(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply string
		code  int
	}{
		{"old release", "8.27.2\n", 0},
		{"empty", "", 0},
		{"malformed", "development build output-confidential-canary\n", 0},
		{"extra output", GitleaksPinnedVersion + "\noutput-confidential-canary\n", 0},
		{"oversized", GitleaksPinnedVersion + strings.Repeat("\n", 5000), 0},
		{"failed command", GitleaksPinnedVersion + "\n", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin, marker := versionProbeFixture(t, tc.reply, tc.code, false)
			parent := t.TempDir()
			target := filepath.Join(parent, testScanTenant)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			runner, err := NewServedGitleaksRunner(bin, []string{parent}).ForTenant(testScanTenant)
			if err != nil {
				t.Fatal(err)
			}
			report, err := runner.ScanWithOptions(t.Context(), target, ScanOptions{})
			if !errors.Is(err, ErrGitleaksVersionMismatch) || report.Scanner != "" {
				t.Fatalf("version refusal = %v, scanner=%q", err, report.Scanner)
			}
			for _, want := range []string{GitleaksPinnedVersion, "checksum-verified", "tools/gitleaks/install.sh"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("operator instruction misses %q", want)
				}
			}
			if strings.Contains(err.Error(), "output-confidential-canary") {
				t.Fatal("version output entered a diagnostic")
			}
			if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("an unproved scanner ran the input scan: %v", err)
			}
		})
	}
}

func TestServedGitleaksAcceptsRequiredActualVersion(t *testing.T) {
	for _, reply := range []string{strings.TrimPrefix(GitleaksPinnedVersion, "v") + "\n", GitleaksPinnedVersion + "\n"} {
		t.Run(strings.TrimSpace(reply), func(t *testing.T) {
			bin, marker := versionProbeFixture(t, reply, 0, false)
			parent := t.TempDir()
			target := filepath.Join(parent, testScanTenant)
			if err := os.Mkdir(target, 0o700); err != nil {
				t.Fatal(err)
			}
			runner, err := NewServedGitleaksRunner(bin, []string{parent}).ForTenant(testScanTenant)
			if err != nil {
				t.Fatal(err)
			}
			report, err := runner.ScanWithOptions(t.Context(), target, ScanOptions{})
			if err != nil || report.EngineVersion != GitleaksPinnedVersion || report.RulesActive != GitleaksDefaultRulesActive+TrstctlRulesActive {
				t.Fatalf("verified scan = version %q, rules %d, error %v", report.EngineVersion, report.RulesActive, err)
			}
			if _, err := os.Stat(marker); err != nil {
				t.Fatalf("the verified input scan did not run: %v", err)
			}
		})
	}
}

func TestGitleaksVersionProbeHonorsCallerDeadline(t *testing.T) {
	bin, marker := versionProbeFixture(t, "", 0, true)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := verifyPinnedGitleaksVersion(ctx, bin)
	if !errors.Is(err, ErrGitleaksVersionMismatch) || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("caller-bounded version query = %v after %s", err, time.Since(start))
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hung version query reached the input scan: %v", err)
	}
}

func TestGitleaksVersionProbeStopsWithoutCallerDeadline(t *testing.T) {
	bin, _ := versionProbeFixture(t, "", 0, true)
	start := time.Now()
	err := verifyPinnedGitleaksVersion(t.Context(), bin)
	if !errors.Is(err, ErrGitleaksVersionMismatch) || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 8*time.Second {
		t.Fatalf("scanner's own version deadline = %v after %s", err, time.Since(start))
	}
}
