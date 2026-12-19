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

func TestKubernetesSourceAddressPreflight(t *testing.T) {
	for _, tc := range []struct {
		name, api string
		cidrs     []string
		want      bool
	}{
		{"loopback hostname missing rule", "https://localhost:6443", nil, false},
		{"loopback hostname mismatch", "https://localhost:6443", []string{"10.45.0.7/32"}, false},
		{"loopback hostname approved", "https://localhost:6443", []string{"127.0.0.1/32"}, true},
		{"public DNS stays offline", "https://api.example.test", nil, true},
		{"loopback missing rule", "https://127.0.0.1:6443", nil, false},
		{"private address missing rule", "https://10.45.0.7:6443", nil, false},
		{"private address wrong rule", "https://10.45.0.7:6443", []string{"10.45.0.8/32"}, false},
		{"matching rule", "https://10.45.0.7:6443", []string{"10.45.0.7/32"}, true},
		{"existing approved subnet", "https://10.45.0.7:6443", []string{"10.45.0.0/24"}, true},
		{"loopback local lab", "https://127.0.0.1:6443", []string{"127.0.0.1/32"}, true},
		{"reserved endpoint", "https://169.254.169.254", []string{"169.254.169.254/32"}, false},
		{"private v6", "https://[fd12::15]:6443", []string{"fd12::15/128"}, true},
		{"v6 mismatch", "https://[fd12::15]:6443", []string{"fd12::16/128"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := config.DynamicSecretProviderConfig{Type: "kubernetes", Endpoint: tc.api, AllowPrivate: len(tc.cidrs) > 0, PrivateEgressCIDRs: tc.cidrs}
			err := checkSourceSetup([]config.DynamicSecretProviderConfig{p})
			if (err == nil) != tc.want {
				t.Fatalf("address check %v, want accepted %t", err, tc.want)
			}
			if err != nil && (!strings.Contains(err.Error(), "private_egress_cidrs") || strings.Contains(err.Error(), tc.api)) {
				t.Fatal("missing safe configuration guidance")
			}
		})
	}
}

func TestPrepareKubernetesPrivateReader(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(dir, "issuer-private")
	if err := secretfile.Create(private, []byte("fixture-data-never-print")); err != nil {
		t.Fatal(err)
	}
	args := []string{"--tenant", "93000000-0000-4000-8000-000000000001", "--type", "kubernetes", "--id", "reports", "--enable-api"}
	for _, tc := range []struct {
		name, api, addresses string
		want                 []string
	}{
		{"literal", "https://127.0.0.1:6443", "127.0.0.1", []string{"127.0.0.1/32"}},
		{"literal6", "https://[fd12::15]:6443", "fd12::15", []string{"fd12::15/128"}},
		{"cluster", "https://api.example.test:443", "10.2.3.4, fd12::15", []string{"10.2.3.4/32", "fd12::15/128"}},
		{"invalid port", "https://10.45.0.7:65536", "10.45.0.7", nil},
		{"no implicit grant", "https://10.45.0.7:6443", "", nil},
		{"wrong literal", "https://10.45.0.7:6443", "10.45.0.8", nil},
		{"extra literal", "https://10.45.0.7:6443", "10.45.0.7,10.45.0.8", nil},
		{"network", "https://api.example.test", "10.0.0.0/8", nil},
		{"duplicate", "https://api.example.test", "10.2.3.4,10.2.3.4", nil},
		{"reserved", "https://api.example.test", "169.254.169.254", nil},
		{"zone", "https://api.example.test", "fd04::12%lo", nil},
		{"public", "https://api.example.test", "8.8.8.8", nil},
		{"invalid", "https://api.example.test", "private-label", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(dir, tc.name+".json")
			input := strings.Join([]string{"new", "", tc.api, tc.addresses, "leased", "cluster", "lease-reader", private, private, file, "save", ""}, "\n")
			var log bytes.Buffer
			err := prepareSource(args, envFunc(nil), strings.NewReader(input), &log)
			if strings.Contains(log.String(), "fixture-data-never-print") || strings.Contains(log.String(), "private-label") {
				t.Fatal("unsafe output")
			}
			if len(tc.want) == 0 {
				if err == nil || strings.Contains(err.Error(), "private-label") {
					t.Fatal("expected safe rejection")
				}
				if _, statErr := os.Stat(file); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("unexpected proposal")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			b, err := secretfile.Load(file)
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := config.Parse(b)
			if err != nil || len(cfg.SecretIntegrations.DynamicProviders) != 1 {
				t.Fatal("expected one source")
			}
			p := cfg.SecretIntegrations.DynamicProviders[0]
			if !p.AllowPrivate || p.AllowInsecureLoopback || !slices.Equal(p.PrivateEgressCIDRs, tc.want) || p.Endpoint != tc.api || p.Namespace != "leased" {
				t.Fatal("unexpected private access")
			}
			if err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": file}), &log, &log); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPrepareSourceCommand(t *testing.T) {
	var log bytes.Buffer
	if err := run(t.Context(), []string{"prepare-source", "--help"}, envFunc(nil), &log, &log); err != nil || !strings.Contains(log.String(), "--tenant") || !strings.Contains(log.String(), "--id") || !strings.Contains(log.String(), "--type") {
		t.Fatalf("missing guided source command or usage, err=%v", err)
	}
}

func TestPrepareSourceBatch(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	ref := filepath.Join(dir, "credential-not-for-display")
	if err := secretfile.Create(ref, []byte("never-print-issuer")); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "current.json")
	original := []byte(`{"future":{"number":9007199254740993},"secrets":{"enable_api":true}}`)
	if err := secretfile.Create(base, original); err != nil {
		t.Fatal(err)
	}
	args := []string{"--tenant", "team", "--type", "postgresql", "--id", "reports", "--allow-static-rotation"}
	env := envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": base})
	start := "orders/prod\ndaily\nsales\n" + ref + "\n\n"
	second := "add\nmysql\norders\n\norders\ndb.example.test:3306\n192.0.2.7\n" + ref + "\n" + ref + "\n"
	third := "add\nkubernetes\ncluster\n\nhttps://127.0.0.1:7443\n127.0.0.1\nleased\ncluster\nlease-reader\n" + ref + "\n" + ref + "\n"
	for _, c := range []struct {
		name, more, answer string
		want               int
	}{
		{"single", "", "save", 1},
		{"combined", second + third, "save", 3},
		{"cancel", second, "cancel", 0},
		{"duplicate", second + "add\nmongodb\nreports\n", "save", 0},
		{"missing", second + "add\npostgresql\nlater\n\ndaily\nsales\n" + filepath.Join(dir, "missing") + "\n\n", "save", 0},
		{"unknown", second + "add\nunknown\nother\n", "save", 0},
		{"invalid id", "add\npostgresql\n--allow-static-rotation\n", "save", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			dest := filepath.Join(dir, c.name+".json")
			var out bytes.Buffer
			err := prepareSource(args, env, strings.NewReader(start+c.more+dest+"\n"+c.answer+"\n"), &out)
			output := out.String()
			if strings.Contains(output, "never-print-issuer") || strings.Contains(output, ref) {
				t.Fatal("credential value or reference disclosed")
			}
			after, readErr := secretfile.Load(base)
			if readErr != nil || !bytes.Equal(after, original) {
				t.Fatal("source file changed")
			}
			if c.want == 0 {
				if err == nil {
					t.Fatal("accepted invalid or cancelled batch")
				}
				if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
					t.Fatal("unexpected partial proposal")
				}
				if c.name == "duplicate" && !strings.Contains(err.Error(), "already") {
					t.Fatal("no duplicate guidance")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(output, "both source IDs") || !strings.Contains(output, "each new source") || !strings.Contains(output, "--check-config") {
				t.Fatal("verification guidance does not fit the proposal")
			}
			saved, err := secretfile.Load(dest)
			if err != nil || !bytes.Contains(saved, []byte("9007199254740993")) || bytes.Contains(saved, []byte("never-print-issuer")) {
				t.Fatal("unrelated configuration lost or secret in file")
			}
			cfg, err := config.Parse(saved)
			if err != nil {
				t.Fatal(err)
			}
			entries := cfg.SecretIntegrations.DynamicProviders
			if len(entries) != c.want {
				t.Fatalf("readers %d, want %d", len(entries), c.want)
			}
			for i, src := range entries {
				if src.TenantID != "team" || src.ID != []string{"reports", "orders", "cluster"}[i] || !slices.Equal(src.AllowedRoles, []string{"reader"}) || src.AllowStaticRotation != (i == 0) {
					t.Fatal("reader scope changed")
				}
			}
			if c.want == 3 && (entries[2].MaxTTL != "30m" || !slices.Equal(entries[2].PrivateEgressCIDRs, []string{"127.0.0.1/32"}) || entries[1].SecretEnvironment != "" || entries[0].SecretEnvironment != "orders/prod") {
				t.Fatal("provider-specific policies lost")
			}
			if err := run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": dest}), &out, &out); err != nil {
				t.Fatal(err)
			}
		})
	}
	dest := filepath.Join(dir, "raced.json")
	review := &editDuringReview{path: base}
	err := prepareSource(args, env, strings.NewReader(start+second+dest+"\nsave\n"), review)
	if !review.triggered || review.err != nil || err == nil || !strings.Contains(err.Error(), "changed during review") {
		t.Fatal("accepted a stale batch")
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("wrote a stale batch")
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
		{"kubernetes", []string{"https://cluster.example.test:6443", "", "leased", "cluster", "lease-reader", private, private}},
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
			if src.AllowPrivate || len(src.PrivateEgressCIDRs) > 0 {
				t.Fatal("public setup must never grant private access")
			}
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
