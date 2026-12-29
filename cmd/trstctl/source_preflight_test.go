// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/redisacl"
)

func TestCheckConfigDynamicSourcePreflight(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(dir, "private-label")
	if err := secretfile.Create(private, []byte("synthetic-content")); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "private-label-missing")
	blank := filepath.Join(dir, "private-label-empty")
	if err := os.WriteFile(blank, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := secretfile.SecurePrivateFile(blank); err != nil {
		t.Fatal(err)
	}
	placeholder := "file:" + filepath.Join(filepath.VolumeName(dir)+string(filepath.Separator), "REPLACE", "postgres-dsn")
	valid := config.DynamicSecretProviderConfig{TenantID: "93000000-0000-4000-8000-000000000001", ID: "reports", Type: "postgresql", AllowedRoles: []string{"reader"}, AdminDSNRef: "file:" + private, Database: "daily", Schema: "sales"}
	for _, tc := range []struct {
		name, field, reason string
		edit                func(*config.DynamicSecretProviderConfig)
	}{
		{"metadata only", "", "", func(*config.DynamicSecretProviderConfig) {}},
		{"resolve stored value only at use", "", "", func(p *config.DynamicSecretProviderConfig) { p.AdminDSNRef = "secret://database/reader" }},
		{"placeholder path", "admin_dsn_ref", "placeholder", func(p *config.DynamicSecretProviderConfig) { p.AdminDSNRef = placeholder }},
		{"missing file", "admin_dsn_ref", "missing", func(p *config.DynamicSecretProviderConfig) { p.AdminDSNRef = "file:" + missing }},
		{"empty file", "admin_dsn_ref", "empty", func(p *config.DynamicSecretProviderConfig) { p.AdminDSNRef = "file:" + blank }},
		{"directory", "admin_dsn_ref", "regular", func(p *config.DynamicSecretProviderConfig) { p.AdminDSNRef = "file:" + dir }},
		{"missing CA", "tls_ca_ref", "missing", func(p *config.DynamicSecretProviderConfig) { p.TLSCARef = "file:" + missing }},
		{"database example", "database", "placeholder", func(p *config.DynamicSecretProviderConfig) { p.Database = "REPLACE_DATABASE" }},
		{"schema example", "schema", "placeholder", func(p *config.DynamicSecretProviderConfig) { p.Schema = "REPLACE_SCHEMA" }},
		{"similar name", "", "", func(p *config.DynamicSecretProviderConfig) { p.Schema = "REPLACE_SCHEMA_archive" }},
		{"mysql example", "account_host", "placeholder", func(p *config.DynamicSecretProviderConfig) {
			p.Type = "mysql"
			p.Schema = ""
			p.AccountHost = "REPLACE-CLIENT-IP"
			p.Addr = "db.example.test:3306"
		}},
		{"redis example", "redis_acl_roles", "placeholder", func(p *config.DynamicSecretProviderConfig) {
			*p = config.DynamicSecretProviderConfig{TenantID: valid.TenantID, ID: valid.ID, Type: "redis", AllowedRoles: valid.AllowedRoles, Addr: "cache.example.test:6379", RedisTLSServerName: "cache.example.test", PasswordRef: valid.AdminDSNRef, RedisACLRoles: map[string]redisacl.Role{"reader": {KeyPrefixes: []string{"REPLACE_PREFIX:"}, Commands: []string{"get"}}}}
		}},
		{"kubernetes example", "kubernetes_audience", "placeholder", func(p *config.DynamicSecretProviderConfig) {
			*p = config.DynamicSecretProviderConfig{TenantID: valid.TenantID, ID: valid.ID, Type: "kubernetes", AllowedRoles: valid.AllowedRoles, Endpoint: "https://api.example.test:6443", Namespace: "leases", BearerTokenRef: valid.AdminDSNRef, RoleBindings: map[string]string{"reader": "Role/lease-reader"}, KubernetesAudience: "REPLACE_AUDIENCE"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			first, p := valid, valid
			first.ID = "other"
			tc.edit(&p)
			doc, err := json.Marshal(map[string]any{"secrets": map[string]bool{"enable_api": true}, "secret_integrations": config.SecretIntegrationsConfig{DynamicProviders: []config.DynamicSecretProviderConfig{first, p}}})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "config.json")
			if err := os.WriteFile(path, doc, 0600); err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = run(t.Context(), []string{"--check-config"}, envFunc(map[string]string{"TRSTCTL_CONFIG_FILE": path}), &out, &out)
			if tc.field == "" {
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(out.String(), "provider contact") {
					t.Error("success did not explain offline scope")
				}
			} else if err == nil || !strings.Contains(err.Error(), "secret_integrations.dynamic_providers[1]."+tc.field) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("expected source field and safe cause, got %v", err)
			}
			for _, s := range []string{"private-label", "synthetic-content", "secret://database/reader"} {
				if strings.Contains(out.String(), s) || err != nil && strings.Contains(err.Error(), s) {
					t.Fatal("disclosed a credential, location or private reference")
				}
			}
		})
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatal("preflight created a file")
	}
}

// The rules are those by which the server picks the CA of a database: what it can use
// passes, and what it never uses is refused before the restart.
func TestCheckConfigRefusesAConnectionStringTheServerCannotUse(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	const base = "postgres://admin:pw-value@127.0.0.1:5432/orders" // #nosec G101 -- the example address of this test, for no real server (CWE-798)
	for _, tc := range []struct {
		name, dsn, tlsCARef, root, want string
	}{
		{name: "a CA file that is read from nowhere", dsn: base + "?sslmode=verify-full&sslrootcert=/etc/db/ca.pem", want: "tls_ca_ref"},
		{name: "a CA file beside tls_ca_ref", dsn: base + "?sslmode=verify-full&sslrootcert=/etc/db/ca.pem", tlsCARef: "file:/etc/db/ca.pem", want: "as well"},
		{name: "the system's CAs beside tls_ca_ref", dsn: base + "?sslmode=verify-full&sslrootcert=system", tlsCARef: "file:/etc/db/ca.pem", want: "not both"},
		{name: "a CA file outside its folder", dsn: base + "?sslmode=verify-full&sslrootcert=/etc/other/ca.pem", root: "/etc/db", want: "database_ca_file_root"},
		{name: "a CA file in its folder", dsn: base + "?sslmode=verify-full&sslrootcert=/etc/db/ca.pem", root: "/etc/db"},
		{name: "the system's CAs", dsn: base + "?sslmode=verify-full&sslrootcert=system"},
		{name: "a setting that is never accepted", dsn: base + "?options=-c%20role=x", want: "does not accept"},
		{name: "a plain connection", dsn: base + "?sslmode=require"},
		{name: "a file that ends with a line break", dsn: base + "?sslmode=require\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, "dsn")
			_ = os.Remove(path)
			if err := secretfile.Create(path, []byte(tc.dsn)); err != nil {
				t.Fatal(err)
			}
			var problems []string
			checkDatabaseConnectionString(config.DynamicSecretProviderConfig{Type: "postgresql", ID: "orders", AdminDSNRef: "file:" + path,
				TLSCARef: tc.tlsCARef, DatabaseCAFileRoot: tc.root},
				func(field, reason string) { problems = append(problems, field+": "+reason) })
			got := strings.Join(problems, "; ")
			if tc.want == "" && got != "" {
				t.Fatalf("refused a connection string that the server uses: %s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Fatalf("got %q, want a refusal that names %q", got, tc.want)
			}
			if strings.Contains(got, "pw-value") {
				t.Fatal("the refusal repeats the password")
			}
		})
	}
}

// A host without an address is said and not refused: the database may start later.
func TestCheckConfigNamesADatabaseHostWithoutAnAddress(t *testing.T) {
	dir := t.TempDir()
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		t.Fatal(err)
	}
	source := func(id, dsn string) config.DynamicSecretProviderConfig {
		path := filepath.Join(dir, id)
		if err := secretfile.Create(path, []byte(dsn)); err != nil {
			t.Fatal(err)
		}
		return config.DynamicSecretProviderConfig{Type: "postgresql", ID: id, AdminDSNRef: "file:" + path}
	}
	sources := []config.DynamicSecretProviderConfig{
		source("orders", "postgres://admin:pw-value@ordrs-db:5432/orders"),
		source("billing", "postgres://admin:pw-value@billing-db:5432/billing"),
		source("local", "postgres://admin:pw-value@127.0.0.1:5432/local"),
		source("slow", "postgres://admin:pw-value@slow-dns:5432/slow"),
	}
	notices := databaseHostNotices(t.Context(), sources, func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "ordrs-db":
			return nil, &net.DNSError{Name: host, IsNotFound: true}
		case "slow-dns":
			return nil, &net.DNSError{Name: host, IsTimeout: true}
		}
		return []string{"192.0.2.1"}, nil
	})
	if len(notices) != 1 || !strings.Contains(notices[0], `"ordrs-db" of source "orders"`) || strings.Contains(notices[0], "pw-value") {
		t.Fatalf("notices = %q", notices)
	}
}
