// SPDX-License-Identifier: BUSL-1.1

package hostsource_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cbom/hostsource"
)

const n0100DPKG = "Package: haproxy\nStatus: install ok installed\nVersion: 2.8.5-1\n\n"

// TestN0100PackageDatabaseOutsideRootsIsNotRead: a confined scan reads a
// package database only from inside an approved root.
func TestN0100PackageDatabaseOutsideRootsIsNotRead(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	conf := filepath.Join(root, "haproxy.cfg")
	if err := os.WriteFile(conf, []byte(x2l7Configs["haproxy-quickstart.cfg"]), 0o600); err != nil {
		t.Fatal(err)
	}
	version := func(db string) string {
		t.Helper()
		findings, err := hostsource.New(conf).WithAllowedRoots(root).WithPackageDatabases(db).Scan(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			if f.ProductVersion != "" {
				return f.ProductVersion
			}
		}
		return ""
	}
	if got := version(packageDB(t, outside, "status", n0100DPKG)); got != "" {
		t.Fatalf("read a package database outside the approved roots: %q", got)
	}
	if got := version(packageDB(t, root, "status", n0100DPKG)); got == "" {
		t.Fatal("a package database inside the approved root was not read")
	}
}

// TestN0100YAMLCipherListStopsAtLowerIndent: an item of an enclosing list is
// not read as a cipher of the nested key.
func TestN0100YAMLCipherListStopsAtLowerIndent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "envoy.yaml")
	body := "outer:\n- name: x\n  tls_params:\n    cipher_suites:\n    - ECDHE-RSA-AES128-GCM-SHA256\n- AES256-SHA\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	findings, err := hostsource.New(path).WithAllowedRoots(dir).WithPackageDatabases().Scan(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range findings {
		if f.Cipher != "" {
			got[f.Cipher] = true
		}
	}
	if !got["ECDHE-RSA-AES128-GCM-SHA256"] || got["AES256-SHA"] {
		t.Fatalf("ciphers = %v; want only the nested key's list", got)
	}
}
