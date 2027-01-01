// SPDX-License-Identifier: BUSL-1.1

package licenseboundary

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestRepoSourcePathIgnoresCheckoutParentNames(t *testing.T) {
	filename := "/Users/example/Desktop/ctlplne-trstctl/qa-worktrees/dev/docs/aud65_test.go"
	if got, want := repoSourcePath(filename, modulePath+"/docs"), "docs/aud65_test.go"; got != want {
		t.Fatalf("repoSourcePath() = %q, want %q", got, want)
	}
	if got, want := repoSourcePath(filename, modulePath+"/docs_test"), "docs/aud65_test.go"; got != want {
		t.Fatalf("repoSourcePath() for external test package = %q, want %q", got, want)
	}
	attach := "/workspace/qa-worktrees/dev/cmd/trstctl/ee_attach.go"
	if got, want := repoSourcePath(attach, modulePath+"/cmd/trstctl.test"), "cmd/trstctl/ee_attach.go"; got != want {
		t.Fatalf("repoSourcePath() for synthetic test package = %q, want %q", got, want)
	}

	eeFilename := "/tmp/a-path-containing-pqc-and-core/internal/pqc/service.go"
	if got, want := repoSourcePath(eeFilename, modulePath+"/internal/pqc"), "internal/pqc/service.go"; got != want {
		t.Fatalf("repoSourcePath() for EE = %q, want %q", got, want)
	}
}

func TestClientTreeIsClassifiedByRepositoryRelativePath(t *testing.T) {
	for _, path := range []string{"clients/embedded/embedded.go", "clients/sdk/go/trstctl/client.go"} {
		if !isClientPath(path) {
			t.Fatalf("client tree path %q was not classified as clients/", path)
		}
	}
	for _, path := range []string{
		"internal/server/clients.go",
		"cmd/trstctl/clients_cmd.go",
		"ee/provider/clients.go",
		"/workspace/clients/embedded/embedded.go",
	} {
		if isClientPath(path) {
			t.Fatalf("non-client path %q was classified as clients/", path)
		}
	}
}

func TestTaggedAttachSeamsAcceptRepositoryRelativePaths(t *testing.T) {
	for _, filename := range []string{
		"cmd/trstctl/ee_attach.go",
		"cmd/trstctl-signer/ee_attach.go",
		"cmd/trstctl-agent/ee_attach_hsm.go",
		"cmd/trstctl-agent/ee_attach.go",
	} {
		if !isTaggedAttachSeam(filename) {
			t.Fatalf("repository-relative attach seam %q was rejected", filename)
		}
	}
	for _, filename := range []string{
		"internal/api/ee_attach.go",
		"cmd/trstctl-agent/cosign_attach.go",
		"cmd/trstctl-agent/ee_attach_hsm_core.go",
		"cmd/trstctl-operator/ee_attach.go",
		"cmd/trstctl-cli/ee_attach.go",
	} {
		if isTaggedAttachSeam(filename) {
			t.Fatalf("unapproved attach seam %q was accepted", filename)
		}
	}
	if isTaggedAttachSeam("cmd/trstctl-agent/cosign_attach.go") {
		t.Fatal("the agent co-sign seam imports nothing from ee/ since PCAS moved into the core and must not be fenced")
	}
}

func TestVendoredEmbeddedPostgresLicenseBoundaryIsExact(t *testing.T) {
	for _, path := range []string{
		"third_party/embedded-postgres/embedded_postgres.go",
		"third_party/embedded-postgres/remote_fetch_test.go",
	} {
		if !isEmbeddedPostgresSource(path) {
			t.Fatalf("fixture escaped exact vendored source prefix: %s", path)
		}
	}
	for _, path := range []string{
		"third_party/other/library.go",
		"internal/embedded-postgres/library.go",
	} {
		if isEmbeddedPostgresSource(path) {
			t.Fatalf("unrelated source acquired the MIT boundary: %s", path)
		}
	}
}

// Copied code keeps its own terms in its header. The exception is the two
// generated files of one folder: not another file there, not another folder.
func TestCopiedWorkloadAPIKeepsItsUpstreamLicense(t *testing.T) {
	reported := func(path, header string) int {
		count := 0
		pass := &analysis.Pass{Report: func(analysis.Diagnostic) { count++ }}
		checkSPDX(pass, &ast.File{}, path, false, false, "// "+header+"\n\npackage x\n")
		return count
	}
	const folder = "internal/protocols/spiffe/workloadpb/"
	for _, name := range []string{"workload.pb.go", "workload_grpc.pb.go"} {
		if reported(folder+name, apacheSPDX) != 0 {
			t.Errorf("%s with its upstream license was reported", name)
		}
		if reported(folder+name, coreSPDX) != 1 {
			t.Errorf("%s under the core license was accepted", name)
		}
	}
	for _, path := range []string{folder + "extra.go", "internal/protocols/spiffe/grpc.go", "internal/api/workload.pb.go"} {
		if reported(path, apacheSPDX) != 1 {
			t.Errorf("%s was allowed to carry %s", path, apacheSPDX)
		}
		if reported(path, coreSPDX) != 0 {
			t.Errorf("%s under the core license was reported", path)
		}
	}
}

// This regression deliberately uses only the pre-existing run entry point, so
// it can demonstrate both false positives against the unchanged analyzer.
func TestCgoAuxiliaryFilesDoNotRequireRepositorySPDX(t *testing.T) {
	for _, name := range []string{"_cgo_gotypes.go", "_cgo_import.go"} {
		t.Run(name, func(t *testing.T) {
			got := licenseBoundaryFixtureDiagnostics(t, name, "internal/fixture", "package fixture\n")
			if len(got) != 0 {
				t.Errorf("compiler auxiliary %s acquired repository SPDX diagnostics: %v", name, got)
			}
		})
	}
}

func TestGeneratedRepositoryFilesStillRequireSPDX(t *testing.T) {
	for _, name := range []string{
		"generated.go",
		"bindings.cgo1.go",
		"_cgo_gotypes_extra.go",
		"_cgo_import_extra.go",
		"_cgo_import.go.backup.go",
		"cgo_gotypes.go",
		"cgo_import.go",
	} {
		t.Run(name, func(t *testing.T) {
			body := "// Code generated by a repository generator; DO NOT EDIT.\npackage fixture\n"
			got := licenseBoundaryFixtureDiagnostics(t, name, "internal/fixture", body)
			if len(got) != 1 || !strings.Contains(got[0], "core file must carry "+coreSPDX) {
				t.Fatalf("repository source lost its SPDX requirement: %v", got)
			}
		})
	}
}

func TestGeneratedRepositoryFilesKeepEditionLicenses(t *testing.T) {
	for _, item := range []struct {
		name, pkg, header, want string
	}{
		{"core", "internal/fixture", coreSPDX, ""},
		{"core-wrong", "internal/fixture", clientSPDX, "core file must not carry"},
		{"client", "clients/fixture", clientSPDX, ""},
		{"client-wrong", "clients/fixture", coreSPDX, "clients/ file must not carry"},
		{"ee", "ee/fixture", eeSPDX, ""},
		{"ee-wrong", "ee/fixture", coreSPDX, "ee/ file must not carry"},
	} {
		t.Run(item.name, func(t *testing.T) {
			body := "// Code generated by a repository generator; DO NOT EDIT.\n// " + item.header + "\npackage fixture\n"
			got := licenseBoundaryFixtureDiagnostics(t, "generated.go", item.pkg, body)
			if item.want == "" {
				if len(got) != 0 {
					t.Fatalf("correct generated repository license was refused: %v", got)
				}
			} else if len(got) != 1 || !strings.Contains(got[0], item.want) {
				t.Fatalf("wrong generated repository license was accepted: %v", got)
			}
		})
	}
}

func TestCgoAuxiliaryFilesStillEnforceCoreImports(t *testing.T) {
	for _, item := range []struct {
		name     string
		header   string
		wantSPDX bool
	}{
		{"_cgo_gotypes.go", "", false},
		{"_cgo_import.go", "", false},
		{"generated.go", coreSPDX, false},
		{"bindings.cgo1.go", coreSPDX, false},
		{"missing-header.cgo1.go", "", true},
	} {
		t.Run(item.name, func(t *testing.T) {
			body := "// Code generated by a tool; DO NOT EDIT.\n"
			if item.header != "" {
				body += "// " + item.header + "\n"
			}
			body += "package fixture\nimport _ \"trstctl.com/trstctl/ee/forbidden\"\n"
			got := licenseBoundaryFixtureDiagnostics(t, item.name, "internal/fixture", body)
			imports, spdx := 0, 0
			for _, diagnostic := range got {
				switch {
				case strings.Contains(diagnostic, "core file imports"):
					imports++
				case strings.Contains(diagnostic, "core file must carry "+coreSPDX):
					spdx++
				default:
					t.Fatalf("unexpected diagnostic: %s", diagnostic)
				}
			}
			wantCount := 1
			if item.wantSPDX {
				wantCount++
			}
			if len(got) != wantCount || imports != 1 || (spdx == 1) != item.wantSPDX {
				t.Fatalf("Core import or original-source SPDX check was lost: %v", got)
			}
		})
	}
}

func licenseBoundaryFixtureDiagnostics(t *testing.T, name, pkg, body string) []string {
	t.Helper()
	filename := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(filename, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, body, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics []string
	pass := &analysis.Pass{
		Fset:  fset,
		Files: []*ast.File{file},
		Pkg:   types.NewPackage(modulePath+"/"+pkg, "fixture"),
		Report: func(diagnostic analysis.Diagnostic) {
			diagnostics = append(diagnostics, diagnostic.Message)
		},
	}
	if _, err := run(pass); err != nil {
		t.Fatal(err)
	}
	return diagnostics
}
