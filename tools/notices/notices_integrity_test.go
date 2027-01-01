// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixtureEETerms = "Owned test fixture for commercial package scope. This is not the trstctl Enterprise license.\n"

// The source-only Core job physically removes ee/. Scope tests therefore own
// their two-edition repository: real public Core/client terms plus explicitly
// synthetic commercial terms. No commercial license is inferred or invented.
func noticeEditionFixture(t *testing.T) *os.Root {
	t.Helper()
	source, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := source.Close(); err != nil {
			t.Error(err)
		}
	})
	fixture, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, name := range []string{"LICENSE", "NOTICE"} {
		body, err := source.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = fixture.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err = fixture.Mkdir("ee", 0o700); err != nil {
		t.Fatal(err)
	}
	if err = fixture.WriteFile("ee/LICENSE", []byte(fixtureEETerms), 0o600); err != nil {
		t.Fatal(err)
	}
	return fixture
}

func completeNoticeFixture(t *testing.T) (options, artifact, string) {
	t.Helper()
	o := options{root: root, client: true, version: "v1.2.3", commit: strings.Repeat("a", 40)}
	terms, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	mpl, err := mozillaText(terms)
	if err != nil {
		t.Fatal(err)
	}
	a := artifact{modules: []component{{name: "example.test/mpl-library", version: "v4.5.6", texts: map[string]string{
		"LICENSE": string(mpl), "NOTICE": "Copyright 2026 The upstream authors.\n", "PATENTS": "Retain this upstream patent notice.\n",
	}}}}
	dir := t.TempDir()
	if err := write(o, a, dir); err != nil {
		t.Fatal(err)
	}
	if err := check(o, a, dir); err != nil {
		t.Fatalf("complete generated bundle refused: %v", err)
	}
	return o, a, dir
}

func replaceNoticePart(t *testing.T, dir, name string, before, after []byte) {
	t.Helper()
	bundle, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := bundle.Close(); err != nil {
			t.Error(err)
		}
	})
	body, err := bundle.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(body, before) != 1 {
		t.Fatalf("control needs exactly one matching text in %s", name)
	}
	if err := bundle.WriteFile(name, bytes.Replace(body, before, after, 1), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLegalCheckerRequiresCompleteThirdPartyTexts(t *testing.T) {
	for _, filename := range []string{"LICENSE", "NOTICE", "PATENTS"} {
		t.Run(filename, func(t *testing.T) {
			o, a, dir := completeNoticeFixture(t)
			original := []byte(strings.TrimRight(a.modules[0].texts[filename], "\n"))
			replaceNoticePart(t, dir, thirdPartyName, original, []byte("QA deliberately removed this body."))
			if err := check(o, a, dir); err == nil {
				t.Fatalf("accepted missing %s body while component name/version remain", filename)
			}
		})
	}
	t.Run("copyright changed", func(t *testing.T) {
		o, a, dir := completeNoticeFixture(t)
		replaceNoticePart(t, dir, thirdPartyName, []byte("The upstream authors."), []byte("A different copyright owner."))
		if err := check(o, a, dir); err == nil {
			t.Fatal("accepted changed upstream copyright")
		}
	})
}

func TestLegalCheckerRequiresVersionedSourceLocations(t *testing.T) {
	const url = "https://proxy.golang.org/example.test/mpl-library/@v/v4.5.6.zip"
	for _, tc := range []struct{ name, before, after string }{
		{"dependency URL removed", url, "QA_REMOVED_SOURCE_URL"},
		{"dependency source version changed", url, "https://proxy.golang.org/example.test/mpl-library/@v/v4.5.7.zip"},
		{"own source URL changed", repositoryURL + "/tree/" + strings.Repeat("a", 40), "https://example.invalid/not-the-source"},
		{"release source archive changed", sourceArchiveName("v1.2.3"), "wrong_source.tar.gz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, a, dir := completeNoticeFixture(t)
			replaceNoticePart(t, dir, sourceName, []byte(tc.before), []byte(tc.after))
			if err := check(o, a, dir); err == nil {
				t.Fatal("accepted incomplete or wrong source availability while original commit remains")
			}
		})
	}
}

func TestCompleteLegalBundlesKeepExistingScopes(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		client, sourceOnly, paid bool
	}{
		{"client binary", true, false, false}, {"core binary", false, false, false},
		{"combined binary", false, false, true}, {"client source", true, true, false}, {"core source", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, a, _ := completeNoticeFixture(t)
			o.root = noticeEditionFixture(t).Name()
			o.client, o.sourceOnly, a.paid = tc.client, tc.sourceOnly, tc.paid
			dir := t.TempDir()
			if err := write(o, a, dir); err != nil {
				t.Fatal(err)
			}
			if err := check(o, a, dir); err != nil {
				t.Fatalf("complete %s bundle refused: %v", tc.name, err)
			}
		})
	}
}

func TestCombinedLegalBundleRequiresAvailableAndExactEETerms(t *testing.T) {
	o, a, _ := completeNoticeFixture(t)
	fixture := noticeEditionFixture(t)
	o.root, o.client, a.paid = fixture.Name(), false, true
	dir := t.TempDir()
	if err := write(o, a, dir); err != nil {
		t.Fatal(err)
	}
	if err := check(o, a, dir); err != nil {
		t.Fatal(err)
	}
	replaceNoticePart(t, dir, eeLicenseName, []byte(fixtureEETerms), []byte("QA replaced the commercial terms.\n"))
	if err := check(o, a, dir); err == nil {
		t.Fatal("accepted a combined bundle with changed commercial terms")
	}
	// Keep a complete old bundle, then remove only the owned source's ee/.
	// Neither generation nor verification may silently substitute Core terms.
	if err := write(o, a, dir); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Remove("ee/LICENSE"); err != nil {
		t.Fatal(err)
	}
	if err := fixture.Remove("ee"); err != nil {
		t.Fatal(err)
	}
	if err := write(o, a, t.TempDir()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("combined generation without ee/: %v", err)
	}
	if err := check(o, a, dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("combined verification without ee/: %v", err)
	}
	a.paid = false
	core := t.TempDir()
	if err := write(o, a, core); err != nil {
		t.Fatalf("Core generation without ee/: %v", err)
	}
	if err := check(o, a, core); err != nil {
		t.Fatalf("Core verification without ee/: %v", err)
	}
}
