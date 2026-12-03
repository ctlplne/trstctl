// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// M0062: a report with more findings than a run keeps is cut and says so.
func TestM0062ScanKeepsAtMostMaxFindingsAndMarksTruncation(t *testing.T) {
	repo := initSecretScanGitRepo(t)
	writeRepoFile(t, repo, "a.env", "API_KEY=x\n")
	var report strings.Builder
	report.WriteString("[")
	for i := 0; i < MaxFindingsPerRun+25; i++ {
		if i > 0 {
			report.WriteString(",")
		}
		report.WriteString(`{"RuleID":"r","File":"a.env","StartLine":1,"Fingerprint":"f` + strconv.Itoa(i) + `"}`)
	}
	report.WriteString("]")
	fake := fakeGitleaksCommand(t, filepath.Join(t.TempDir(), "args.txt"), filepath.Join(t.TempDir(), "config.toml"), report.String())
	got, err := (&GitleaksRunner{Binary: fake, AllowedRoots: []string{repo}}).Scan(context.Background(), repo)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Findings) != MaxFindingsPerRun || !got.Truncated {
		t.Fatalf("findings=%d truncated=%v, want %d and true", len(got.Findings), got.Truncated, MaxFindingsPerRun)
	}
}
