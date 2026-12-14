// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeployFailureHistoryDistinguishesMissingAndEmptyLogs(t *testing.T) {
	p := filepath.Join(t.TempDir(), "history.jsonl")
	var output bytes.Buffer
	if err := printDeployFailures(&output, p); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"not found", p, "--key", "--deploy-failure-log"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing log should explain %q, got %q", want, output.String())
		}
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Error("read created log")
	}
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if err := printDeployFailures(&output, p); err != nil || !strings.Contains(output.String(), "empty") || !strings.Contains(output.String(), "this relay") || strings.Contains(output.String(), "not found") {
		t.Fatalf("empty history: %q, %v", output.String(), err)
	}
}
