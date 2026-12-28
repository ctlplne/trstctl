// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// freeFamilyDirs hold the families that attach in every build and need no
// license. A comment that calls one of them paid makes a reader believe that a
// free feature needs a license.
var freeFamilyDirs = []string{
	"agentid", "decommission", "kmip", "pqc", "pqcmigration", "pqcruntime",
	"reconcile", "rpverify", "succession", "translog",
}

var (
	// paidFamilyWords match anywhere in a comment of a free family.
	paidFamilyWords = regexp.MustCompile(`(?i)proprietary|enterprise/provider|\bee/? fence|` +
		`\b(paid|commercial|licensed|enterprise) (package|feature|gate)\b|\blicensed (KMIP|runtime|factory)\b|` +
		`Feature(PCAS|AgentDelegation|Reconcile|PQC|Decommission)\b`)
	// paidPackageWords match in a package comment, which describes the package itself.
	paidPackageWords = regexp.MustCompile(`(?i)\b(paid|commercial|enterprise)\b`)
)

func TestFreeFamiliesAreNotCalledPaid(t *testing.T) {
	for _, family := range freeFamilyDirs {
		root := filepath.Join("..", "internal", family)
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
				return err
			}
			return checkFamilyComments(t, path)
		})
		if err != nil {
			t.Fatalf("read %s: %v", root, err)
		}
	}
}

func checkFamilyComments(t *testing.T, path string) error {
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, nil, parser.ParseComments)
	if err != nil {
		return err
	}
	for _, group := range file.Comments {
		// Joined into one line so that a phrase split by a line break still matches.
		text := strings.Join(strings.Fields(group.Text()), " ")
		word := paidFamilyWords.FindString(text)
		if word == "" && group == file.Doc {
			word = paidPackageWords.FindString(text)
		}
		if word != "" {
			t.Errorf("%s: a comment says %q, but this family is free: it works without a license and without ee/",
				files.Position(group.Pos()), word)
		}
	}
	return nil
}
