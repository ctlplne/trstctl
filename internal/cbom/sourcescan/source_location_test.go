// SPDX-License-Identifier: BUSL-1.1

package sourcescan_test

import (
	"encoding/base64"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cbom/sourcescan"
)

func TestSourceReportRoundTripsDistinctFileNames(t *testing.T) {
	paths := []string{"folder/税 & totals.py", "dir/\xff.py", "dir/\xfe.py", "dir/\ufffd.py", "~bytes~YWJj"}
	scope := sourcescan.Scope{Files: len(paths), Skipped: []sourcescan.SkippedFile{{File: "missing/\xfe.py", Reason: "unreadable"}}}
	var uses []sourcescan.Use
	for _, p := range paths {
		uses = append(uses, sourcescan.Use{File: p, API: "hashlib.sha256", Language: "python", Algorithm: "SHA256", Library: "hashlib", Line: 23})
	}
	doc, err := scope.CBOM(uses, "0a1b2c3d-4e5f-4a6b-8c7d-8e9f0a1b2c3d")
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := sourcescan.ReadSourceEvidence(doc)
	if err != nil {
		t.Fatalf("writer produced unreadable evidence: %v", err)
	}
	if len(evidence.Calls) != len(paths) || len(evidence.Skipped) != 1 {
		t.Fatal("missing source evidence")
	}
	check := func(original, location string, encoded bool) {
		t.Helper()
		if !encoded {
			if location != original {
				t.Fatalf("valid name changed from %q to %q", original, location)
			}
			return
		}
		b64, ok := strings.CutPrefix(location, "~bytes~")
		got, err := base64.RawURLEncoding.DecodeString(b64)
		if !ok || err != nil || string(got) != original {
			t.Fatalf("cannot recover %q from %q", original, location)
		}
	}
	for i, c := range evidence.Calls {
		check(paths[i], c.File, i == 1 || i == 2 || i == 4)
	}
	check("missing/\xfe.py", evidence.Skipped[0].File, true)
	if scope.Skipped[0].File != "missing/\xfe.py" {
		t.Fatal("report writer changed the original file list")
	}
}
