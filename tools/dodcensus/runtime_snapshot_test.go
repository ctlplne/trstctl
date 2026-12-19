// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"strings"
	"testing"
)

func TestRuntimeBindingRechecksChangedSourceAfterSuccessfulTrace(t *testing.T) {
	repo := t.TempDir()
	writeGateFixture(t, repo, false)
	manifest := validManifest(t, repo, enforcementRequired)
	entry := manifest.Entries[0]
	sibling := entry
	sibling.ID = "connector.apache"
	sibling.CardID = "WIRE-CONN-102"
	sibling.Runtime.Path = "/api/v1/connectors/apache"
	profile := manifest.BuildProfiles["static"]
	profile.testSyntax = &runtimeSyntaxCache{}
	inspect := func() checkEvidence {
		return inspectRuntimeBindingForGroup(repo, entry, manifest.Substrates, []Entry{entry, sibling}, profile)
	}
	if first := inspect(); !first.OK {
		t.Fatal(first.Detail)
	}
	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(entry.Runtime.File)
	if err != nil {
		t.Fatal(err)
	}
	// Change bytes without changing size or the pathname. The next inspection
	// must parse the modified code even if the file timestamp is unchanged.
	if len(raw) < 24 {
		t.Fatal("short source fixture")
	}
	raw[len(raw)-1] = '('
	if err := root.WriteFile(entry.Runtime.File, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if second := inspect(); second.OK || !strings.Contains(second.Detail, "parse runtime helper") {
		t.Fatalf("stale inspection: %+v", second)
	}
}
