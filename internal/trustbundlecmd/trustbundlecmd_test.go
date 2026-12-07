// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package trustbundlecmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Main(args, "trustbundle", &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

func TestListPrintsTheShippedDistrustList(t *testing.T) {
	out, _, code := run(t, "list")
	if code != 0 || !strings.Contains(out, "shipped distrust list updated") || !strings.Contains(out, "spki ") {
		t.Fatalf("list = %d %q", code, out)
	}
}

func TestUsageAndUnknownCommands(t *testing.T) {
	if _, errOut, code := run(t); code != 1 || !strings.Contains(errOut, "usage: trustbundle filter|probe|list|audit") {
		t.Fatalf("no command = %d %q", code, errOut)
	}
	if _, errOut, code := run(t, "bogus"); code != 1 || !strings.Contains(errOut, `unknown command "bogus"`) {
		t.Fatalf("unknown command = %d %q", code, errOut)
	}
	for _, args := range [][]string{{"filter"}, {"probe"}, {"audit"}, {"filter", "-in", "x"}} {
		if _, _, code := run(t, args...); code != 1 {
			t.Fatalf("%v = %d, want a refusal", args, code)
		}
	}
}

// filter drops what the shipped distrust list covers: the emSign intermediate
// in the trust package's test data is on it, so the bundle comes out empty of it
// and the report names the drop.
func TestFilterDropsDistrustedCertificatesAndWritesReport(t *testing.T) {
	in, err := filepath.Abs(filepath.Join("..", "crypto", "trust", "testdata", "em-ov-tls-ca-g3c.pem"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out, report := filepath.Join(dir, "sub", "bundle.crt"), filepath.Join(dir, "report.json")
	stdout, stderr, code := run(t, "filter", "-in", in, "-out", out, "-report", report)
	if code != 0 {
		t.Fatalf("filter = %d: %s %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "dropped 1") && !strings.Contains(stdout, "  dropped ") {
		t.Fatalf("filter output %q does not name the dropped certificate", stdout)
	}
	if bundle, err := os.ReadFile(out); err != nil || bytes.Contains(bundle, []byte("BEGIN CERTIFICATE")) { // #nosec G304 -- the test reads or writes only a path under its own t.TempDir (CWE-22)
		t.Fatalf("the filtered bundle still carries the distrusted certificate: %v", err)
	}
	if body, err := os.ReadFile(report); err != nil || !strings.Contains(string(body), "Dropped") && !strings.Contains(string(body), "dropped") { // #nosec G304 -- the test reads or writes only a path under its own t.TempDir (CWE-22)
		t.Fatalf("report = %q, %v", body, err)
	}
	// -expect pins the count of certificates kept.
	if _, errOut, code := run(t, "filter", "-in", in, "-out", out, "-expect", "5"); code != 1 || !strings.Contains(errOut, "expected 5") {
		t.Fatalf("filter -expect = %d %q", code, errOut)
	}
}
