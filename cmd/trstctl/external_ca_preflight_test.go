// SPDX-License-Identifier: BUSL-1.1
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

func TestOfflineExternalCASetup(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	credential := func(name, contents string) string {
		f := filepath.Join(dir, "sensitive-label-"+name)
		if err := os.WriteFile(f, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if err := secretfile.SecurePrivateFile(f); err != nil {
			t.Fatal(err)
		}
		return "file:" + f
	}
	token := credential("token", "private-synthetic-value\n")
	blank := credential("blank", "\r\n")
	empty := credential("empty", "")
	if !usableIssuerCredential(strings.TrimPrefix(blank, "file:"), true) {
		t.Fatal("binary keytab bytes must not be trimmed")
	}
	if usableIssuerCredential(strings.TrimPrefix(empty, "file:"), true) {
		t.Fatal("empty keytab passed preflight")
	}

	missing := filepath.Join(dir, "sensitive-label-missing")
	conf := filepath.Join(dir, "test.json")
	good := config.ExternalCAConfig{ID: "lab-vault", Name: "Lab CA", Type: "vaultpki", TenantID: "93000000-0000-4000-8000-000000000001", Endpoint: "https://issuer.invalid", Mount: "pki", Role: "web", BearerTokenRef: token}
	for _, tc := range []struct {
		name   string
		change func(*config.ExternalCAConfig)
		want   string
	}{
		{"valid", func(*config.ExternalCAConfig) {}, ""},
		{"missing token", func(a *config.ExternalCAConfig) { a.BearerTokenRef = "file:" + missing }, "bearer_token_ref"},
		{"empty token", func(a *config.ExternalCAConfig) { a.BearerTokenRef = empty }, "bearer_token_ref"},
		{"line breaks only", func(a *config.ExternalCAConfig) { a.BearerTokenRef = blank }, "bearer_token_ref"},
		{"directory", func(a *config.ExternalCAConfig) { a.BearerTokenRef = "file:" + dir }, "bearer_token_ref"},
		{"missing root", func(a *config.ExternalCAConfig) { a.Network.RootCAFile = missing }, "network.root_ca_file"},
		{"malformed root", func(a *config.ExternalCAConfig) { a.Network.RootCAFile = strings.TrimPrefix(token, "file:") }, "network.root_ca_file"},
		{"private IP outside policy", func(a *config.ExternalCAConfig) { a.Endpoint = "https://10.12.13.14:8200" }, "endpoint"},
		{"private IP in policy", func(a *config.ExternalCAConfig) {
			a.Endpoint = "https://10.12.13.14:8200"
			a.Network.AllowPrivateEndpoint = true
			a.Network.PrivateEgressCIDRs = []string{"10.12.13.14/32"}
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			other := good
			other.ID = "other"
			item := good
			tc.change(&item)
			raw, err := json.Marshal(map[string]any{"external_cas": []config.ExternalCAConfig{other, item}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(conf, raw, 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": conf}), &out, &out)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				for _, id := range []string{"lab-vault", "other", "lab-vaul", "Lab CA"} {
					var report bytes.Buffer
					err = run(t.Context(), []string{"--check-config", "--expect-external-ca", id}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": conf}), &report, &report)
					if (err == nil) != (id == "lab-vault" || id == "other") {
						t.Fatalf("wrong exact match for %q: %v", id, err)
					}
				}
				if !strings.Contains(out.String(), "external_cas: 2") || !strings.Contains(out.String(), "No provider contact") {
					t.Fatal("missing offline CA summary")
				}
			} else if err == nil || !strings.Contains(err.Error(), "external_cas[1]."+tc.want) {
				t.Errorf("expected field %q, got %v", tc.want, err)
			}
			for _, leak := range []string{"sensitive-label", "private-synthetic-value", dir} {
				if strings.Contains(out.String(), leak) || err != nil && strings.Contains(err.Error(), leak) {
					t.Fatal("preflight disclosed a credential or path")
				}
			}
		})
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("preflight created a missing file")
	}
}

func TestExternalCASelectionForOfflineCheck(t *testing.T) {
	var out bytes.Buffer
	if err := run(t.Context(), []string{"--check-config", "--expect-external-ca", "my-vault"}, emptyEnv, &out, &out); err == nil || !strings.Contains(err.Error(), "TRSTCTL_CONFIG_FILE") {
		t.Fatalf("expected an actionable error when no file was selected, got %v", err)
	}
	for _, args := range [][]string{{"--expect-external-ca", "my-vault"}, {"--check-config", "--expect-external-ca="}} {
		if _, _, err := parseRootFlags(args, &out); err == nil {
			t.Fatal("accepted an incomplete CA check")
		}
	}
}

func TestCheckExternalCASetupNamesEveryMissingCA(t *testing.T) {
	issuers := []config.ExternalCAConfig{{ID: "present", Type: "shellca"}}
	err := checkExternalCASetup(issuers, []string{"present", "first-missing", "second-missing"})
	if err == nil || !strings.Contains(err.Error(), "first-missing") || !strings.Contains(err.Error(), "second-missing") || strings.Contains(err.Error(), `"present"`) {
		t.Fatalf("missing CAs are not named: %v", err)
	}
}
