// SPDX-License-Identifier: BUSL-1.1

package boundary

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const modulePath = "trstctl.com/trstctl"

// source is what the check reads from one file outside ee/.
type source struct {
	imports   []string
	literals  []string
	constants []string // license.Feature... selectors
}

// AttachFiles are the only files outside ee/ that import it. They name every
// feature they switch on, so the check does not read them; the import boundary
// (tools/trstctllint/licenseboundary) and the editions gate hold them.
var AttachFiles = []string{
	"cmd/trstctl/ee_attach.go",
	"cmd/trstctl-signer/ee_attach.go",
	"cmd/trstctl-agent/ee_attach_hsm.go",
	"cmd/trstctl-agent/ee_attach.go",
}

// skippedDirs are trees that ship no product code of their own.
var skippedDirs = map[string]bool{
	".git": true, ".tmp": true, ".supply-chain": true, "node_modules": true, "vendor": true,
	"dist": true, "coverage": true, "testdata": true, "third_party": true,
}

// skippedRoots are top-level trees that are not the product: the license table
// itself, developer tools, and the generated ledger that names every feature.
var skippedRoots = []string{"ee", "tools", "docs", "deploy", "test", "internal/license", "internal/editionledger"}

var webTestFile = regexp.MustCompile(`(\.test\.|\.spec\.|\.stories\.|/__tests__/|/test/|\.d\.m?ts$|\.gen\.tsx?$|/i18n/)`)

// scannable reports whether the check reads this repository path.
func scannable(rel string) bool {
	switch {
	case strings.HasSuffix(rel, ".go"):
		return !strings.HasSuffix(rel, "_test.go")
	case strings.HasPrefix(rel, "web/src/") && (strings.HasSuffix(rel, ".ts") || strings.HasSuffix(rel, ".tsx")):
		return !webTestFile.MatchString("/" + rel)
	}
	return false
}

// walkSources reads every scannable file below root.
func walkSources(root string) (map[string]source, error) {
	out := map[string]source{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (skippedDirs[d.Name()] || isUnder(rel, skippedRoots...)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !scannable(rel) || slices.Contains(AttachFiles, rel) {
			return nil
		}
		body, err := os.ReadFile(p) // #nosec G304 G122 -- developer tool reading the repo paths it is pointed at (CWE-22)
		if err != nil {
			return err
		}
		if strings.HasSuffix(rel, ".go") {
			src, err := readGo(rel, body)
			if err != nil {
				return err
			}
			out[rel] = src
			return nil
		}
		out[rel] = readWeb(rel, string(body))
		return nil
	})
	return out, err
}

func readGo(rel string, body []byte) (source, error) {
	file, err := parser.ParseFile(token.NewFileSet(), rel, body, parser.SkipObjectResolution)
	if err != nil {
		return source{}, err
	}
	var src source
	for _, spec := range file.Imports {
		if p, err := strconv.Unquote(spec.Path.Value); err == nil {
			src.imports = append(src.imports, p)
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.BasicLit:
			if node.Kind == token.STRING {
				if s, err := strconv.Unquote(node.Value); err == nil {
					src.literals = append(src.literals, s)
				}
			}
		case *ast.SelectorExpr:
			if x, ok := node.X.(*ast.Ident); ok && x.Name == "license" && strings.HasPrefix(node.Sel.Name, "Feature") {
				src.constants = append(src.constants, node.Sel.Name)
			}
		}
		return true
	})
	return src, nil
}

var (
	webComment = regexp.MustCompile(`(?s)/\*.*?\*/|(?m)^\s*//.*$`)
	webImport  = regexp.MustCompile(`(?:from\s+|import\s*\(\s*|import\s+)["']([^"']+)["']`)
	webLiteral = regexp.MustCompile("\"([^\"\\\\\n]*)\"|'([^'\\\\\n]*)'|`([^`\\\\]*)`")
)

// readWeb takes import targets and string literals from a console module.
// Import targets become repository paths without an extension.
func readWeb(rel, body string) source {
	body = webComment.ReplaceAllString(body, "")
	var src source
	for _, m := range webImport.FindAllStringSubmatch(body, -1) {
		switch target := m[1]; {
		case strings.HasPrefix(target, "@/"):
			src.imports = append(src.imports, "web/src/"+strings.TrimPrefix(target, "@/"))
		case strings.HasPrefix(target, "."):
			src.imports = append(src.imports, path.Join(path.Dir(rel), target))
		}
	}
	for _, m := range webLiteral.FindAllStringSubmatch(body, -1) {
		src.literals = append(src.literals, m[1]+m[2]+m[3])
	}
	return src
}

func isUnder(rel string, roots ...string) bool {
	for _, r := range roots {
		if rel == r || strings.HasPrefix(rel, r+"/") {
			return true
		}
	}
	return false
}
