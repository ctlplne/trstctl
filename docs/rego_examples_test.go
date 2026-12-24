// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/policy"
)

// regoExample is one policy module printed in the documentation.
type regoExample struct {
	file   string
	line   int
	module string
}

// regoExamples returns every Rego module in the pages: a fenced block marked
// rego, a block whose first line declares a trstctl package, and a module
// given as a YAML block scalar under a key named module.
func regoExamples(t *testing.T) []regoExample {
	t.Helper()
	var pages []string
	if err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr == nil && !entry.IsDir() && strings.HasSuffix(path, ".md") {
			pages = append(pages, path)
		}
		return walkErr
	}); err != nil {
		t.Fatal(err)
	}
	var out []regoExample
	for _, page := range pages {
		raw, err := os.ReadFile(page) // #nosec G304 -- a page of this repository's documentation (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, regoExamplesIn(page, strings.Split(string(raw), "\n"))...)
	}
	return out
}

func regoExamplesIn(path string, lines []string) []regoExample {
	var out []regoExample
	for i := 0; i < len(lines); i++ {
		fence := strings.TrimLeft(lines[i], " \t")
		if !strings.HasPrefix(fence, "```") {
			continue
		}
		indent := len(lines[i]) - len(fence)
		lang := strings.TrimSpace(strings.TrimPrefix(fence, "```"))
		start := i + 1
		end := start
		for end < len(lines) && !strings.HasPrefix(strings.TrimLeft(lines[end], " \t"), "```") {
			end++
		}
		body := make([]string, 0, end-start)
		for _, line := range lines[start:end] {
			body = append(body, strings.TrimPrefix(line, strings.Repeat(" ", indent)))
		}
		text := strings.Join(body, "\n")
		switch {
		case lang == "rego" || strings.HasPrefix(strings.TrimSpace(text), "package trstctl."):
			out = append(out, regoExample{file: path, line: start + 1, module: text})
		case lang == "yaml":
			out = append(out, yamlModules(path, start, body)...)
		}
		i = end
	}
	return out
}

// yamlModules finds the module: | block scalars of a YAML example.
func yamlModules(path string, first int, body []string) []regoExample {
	var out []regoExample
	for i := 0; i < len(body); i++ {
		trimmed := strings.TrimLeft(body[i], " ")
		if trimmed != "module: |" {
			continue
		}
		keyIndent := len(body[i]) - len(trimmed)
		var module []string
		j := i + 1
		for ; j < len(body); j++ {
			if strings.TrimSpace(body[j]) != "" && len(body[j])-len(strings.TrimLeft(body[j], " ")) <= keyIndent {
				break
			}
			module = append(module, strings.TrimPrefix(body[j], strings.Repeat(" ", keyIndent+2)))
		}
		out = append(out, regoExample{file: path, line: first + i + 2, module: strings.Join(module, "\n")})
		i = j - 1
	}
	return out
}

// Every Rego module printed in the documentation compiles with the engine that
// trstctl runs, so a reader who pastes one does not meet a syntax error.
func TestDocumentedRegoExamplesCompile(t *testing.T) {
	examples := regoExamples(t)
	if len(examples) < 5 {
		t.Fatalf("found %d Rego examples in the pages; the extraction is broken", len(examples))
	}
	for _, example := range examples {
		module := example.module
		if !strings.Contains(module, "package ") {
			// A fragment shows rules for the lifecycle policy module.
			module = "package trstctl.policy\n\n" + module
		}
		var err error
		if strings.Contains(module, "package trstctl.abac") {
			_, err = policy.NewABAC(policy.ABACConfig{Module: module})
		} else {
			_, err = policy.New(policy.Config{Module: module})
		}
		if err != nil {
			t.Errorf("%s:%d: the Rego example does not compile: %v", example.file, example.line, err)
		}
	}
}
