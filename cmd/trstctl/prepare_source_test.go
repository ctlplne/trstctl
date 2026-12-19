// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestPrepareSourceCommand(t *testing.T) {
	var log bytes.Buffer
	if err := run(t.Context(), []string{"prepare-source", "--help"}, envFunc(nil), &log, &log); err != nil || !strings.Contains(log.String(), "--tenant") || !strings.Contains(log.String(), "--id") || !strings.Contains(log.String(), "--type") {
		t.Fatalf("missing guided source command or usage, err=%v", err)
	}
}

func TestPrepareReaderPlan(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(dir, "issuer-private")
	if err := secretfile.Create(private, []byte("fixture-data-never-print")); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "service.json")
	original := []byte(`{"secrets":{"enable_api":true},"unrelated":{"future":"preserve-this"}}`)
	if err := secretfile.Create(base, original); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		kind   string
		fields []string
	}{
		{"postgresql", []string{"daily", "sales", private, ""}},
		{"mysql", []string{"daily", "db.example.test:3306", "192.0.2.7", private, private}},
		{"mongodb", []string{"daily", private, private}},
		{"redis", []string{"cache.example.test:6379", "cache.example.test", "daily:", private, private}},
		{"kubernetes", []string{"https://cluster.example.test:6443", "leased", "cluster", "lease-reader", private, private}},
	} {
		t.Run(c.kind, func(t *testing.T) {
			file := filepath.Join(dir, c.kind+".json")
			args := []string{"--tenant", "93000000-0000-4000-8000-000000000001", "--type", c.kind, "--id", "reports"}
			if c.kind == "mysql" {
				args = append(args, "--allow-static-rotation")
			}
			entries := []string{"orders/test"}
			entries = append(entries, c.fields...)
			entries = append(entries, file, "save", "")
			input := strings.Join(entries, "\n")
			var log bytes.Buffer
			env := envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": base})
			if err := prepareSource(args, env, strings.NewReader(input), &log); err != nil {
				t.Fatalf("plan failed %s %v", log.String(), err)
			}
			if strings.Contains(log.String(), "issuer-private") || strings.Contains(log.String(), "fixture-data") || !strings.Contains(log.String(), "--check-config") {
				t.Fatal("unexpected output")
			}
			after, err := secretfile.Load(base)
			if err != nil || !bytes.Equal(after, original) {
				t.Fatal("changed live file")
			}
			proposal, err := secretfile.Load(file)
			if err != nil || !bytes.Contains(proposal, []byte("preserve-this")) || bytes.Contains(proposal, []byte("fixture-data")) {
				t.Fatal("invalid or unsafe proposal")
			}
			cfg, err := config.Parse(proposal)
			if err != nil || len(cfg.SecretIntegrations.DynamicProviders) != 1 {
				t.Fatal("missing provider")
			}
			src := cfg.SecretIntegrations.DynamicProviders[0]
			if src.ID != "reports" || src.SecretEnvironment != "orders/test" || src.Type != c.kind || src.AllowStaticRotation != (c.kind == "mysql") || !slices.Equal(src.AllowedRoles, []string{"reader"}) {
				t.Fatal("provider scope changed")
			}
			if err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": file}), &log, &log); err != nil {
				t.Fatal(err)
			}
			if err := prepareSource(args, env, strings.NewReader(input), &log); err == nil {
				t.Fatal("overwrote existing proposal")
			}
			if err := prepareSource(args, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": file}), strings.NewReader(input), &log); err == nil || !strings.Contains(err.Error(), "already") {
				t.Fatal("duplicate not explained before prompting")
			}
			again, err := secretfile.Load(file)
			if err != nil || !bytes.Equal(again, proposal) {
				t.Fatal("overwritten")
			}
		})
	}
}

// Changing the current configuration while somebody reviews a proposal
// must not lose a new source when they later switch over.
type editDuringReview struct {
	path      string
	triggered bool
	err       error
}

func (w *editDuringReview) Write(data []byte) (int, error) {
	if !w.triggered && bytes.Contains(data, []byte("Type save")) {
		w.triggered = true
		w.err = os.WriteFile(w.path, []byte(`{"secrets":{"enable_api":true},"new_host_settings":42}`), 0600)
	}
	return len(data), w.err
}

func TestPrepareSourceDetectsChangesBeforeSave(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(dir, "issuer")
	base := filepath.Join(dir, "service.json")
	next := filepath.Join(dir, "next.json")
	if err := secretfile.Create(base, []byte(`{"secrets":{"enable_api":true}}`)); err != nil {
		t.Fatal(err)
	}
	if err := secretfile.Create(ref, []byte("demo")); err != nil {
		t.Fatal(err)
	}
	args := []string{"--tenant", "93000000-0000-4000-8000-000000000001", "--type", "postgresql", "--id", "reports"}
	review := &editDuringReview{path: base}
	err := prepareSource(args, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": base}), strings.NewReader("\ndaily\nsales\n"+ref+"\n\n"+next+"\nsave\n"), review)
	if !review.triggered || review.err != nil {
		t.Fatal("review did not edit the input file")
	}
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatal("accepted an out-of-date proposal")
	}
	if _, err := os.Stat(next); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote a stale proposal")
	}
}

func TestPrepareReaderRefusesIncompleteSetup(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(dir, "issuer")
	if err := secretfile.Create(ref, []byte("sample")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "test.json")
	args := []string{"--tenant", "93000000-0000-4000-8000-000000000001", "--type", "postgresql", "--id", "reports", "--enable-api"}
	const prefix = "new\n\ndaily\nsales\n"
	end := "\n\n" + file + "\nsave\n"
	for _, input := range []string{"", "\n", "new\n", "new\n\n" + strings.Repeat("a", 9000) + "\n", prefix + "postgres://fake:private-label@server/secret" + end, prefix + ref + ".missing" + end, prefix + ref + "\n\n" + file + "\nno\n", prefix + ref + "\n\n" + file + "\n"} {
		var log bytes.Buffer
		err := prepareSource(args, envFunc(nil), strings.NewReader(input), &log)
		if err == nil || strings.Contains(err.Error()+log.String(), "private-label") {
			t.Fatal("accepted or echoed invalid input")
		}
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unexpected file")
		}
	}
	var log bytes.Buffer
	if err := prepareSource(args, envFunc(nil), strings.NewReader(prefix+ref+end), &log); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": file}), &log, &log); err != nil {
		t.Fatal(err)
	}
}

type brokenSourceOutput struct{}

func (brokenSourceOutput) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
func TestPrepareSourceStopOnLostTerminal(t *testing.T) {
	input := strings.NewReader("new\n")
	err := prepareSource([]string{"--tenant", "tenant", "--type", "postgresql", "--id", "report", "--enable-api"}, envFunc(nil), input, brokenSourceOutput{})
	if !errors.Is(err, io.ErrClosedPipe) || input.Len() != len("new\n") {
		t.Fatal("prompt continued after losing output")
	}
}
