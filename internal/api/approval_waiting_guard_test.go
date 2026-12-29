// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// Every refusal that waits for an approval names its request in a form that
// sayWhoDecides reads, so that a page and a command can say who decides it and
// link to it. A new text without the request fails here.
func TestEveryWaitingRefusalNamesItsRequest(t *testing.T) {
	dirs := []string{"."}
	if repotree.HasPaidCode(t) {
		dirs = append(dirs, "../../ee")
	}
	checked := 0
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(node ast.Node) bool {
				literal, ok := node.(*ast.BasicLit)
				if !ok || literal.Kind != token.STRING {
					return true
				}
				text, err := strconv.Unquote(literal.Value)
				if err != nil || !strings.Contains(text, "dual control: approval_required") {
					return true
				}
				checked++
				if !strings.Contains(text, "request_id=") {
					t.Errorf("%s: %q waits for an approval and names no request; write request_id=... so that the refusal can say who decides it", path, text)
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked == 0 {
		t.Fatal("found no waiting refusal to check")
	}
}

func TestWaitingRefusalTextIsRecognized(t *testing.T) {
	for _, detail := range []string{
		"dual control: approval_required:policy-1 request_id=0f8fad5b-d9cb-469f-a165-70867728950e intent_digest=sha256:ab: wait",
		"dual control: approval_required request_id=0f8fad5b-d9cb-469f-a165-70867728950e intent_digest=sha256:ab",
	} {
		refusal := errStatus(http.StatusForbidden, detail)
		if found := waitingRequestIDPattern.FindStringSubmatch(refusal.Error()); found == nil || found[1] != "0f8fad5b-d9cb-469f-a165-70867728950e" {
			t.Errorf("no request found in %q", detail)
		}
	}
}
