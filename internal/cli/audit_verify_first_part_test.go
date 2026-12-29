// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// A split export without its first part is not complete: the verifier refuses it unless the
// caller names the sequence after which the export begins.
func TestAuditVerifyRefusesPartsWithoutTheFirstPartUnlessTheStartIsNamed(t *testing.T) {
	fake, keys := newSplitExportServer(t)
	dir := t.TempDir()
	write := func(name string, after uint64) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, fake.part(after, 3), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("part-001.json", 0)
	second, third := write("part-002.json", 3), write("part-003.json", 6)
	verify := func(extra ...string) (int, string, string) {
		var out, errs bytes.Buffer
		args := append([]string{"audit", "verify", "--audit-jwks", keys, "--artifact", second, "--artifact", third}, extra...)
		code := cli.Run(t.Context(), args, cli.Env{}, strings.NewReader(""), &out, &errs)
		return code, out.String(), errs.String()
	}
	code, _, errs := verify()
	if code == 0 || !strings.Contains(errs, "first part is missing") {
		t.Fatalf("exit %d, stderr %q: want a refusal that names the missing first part", code, errs)
	}
	code, out, errs := verify("--starts-after", "3")
	if code != 0 || !strings.Contains(out, `"starts_after_sequence": 3`) || !strings.Contains(out, "generated_at") {
		t.Fatalf("exit %d, stdout %q, stderr %q: want the named start accepted and the generation times printed", code, out, errs)
	}
}
