// SPDX-License-Identifier: BUSL-1.1

package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
)

// TestSecretsKEKDefault: the KEK file has a sensible default under the data dir so
// single-node eval provisions one automatically.
func TestSecretsKEKDefault(t *testing.T) {
	if config.Default().Secrets.KEKFile == "" {
		t.Error("secrets.kek_file should have a default path")
	}
}

// TestSecretsKEKEnvOverride: operators point the KEK at their own (HSM-exported or
// managed) key file via the environment.
func TestSecretsKEKEnvOverride(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"TRSTCTL_POSTGRES_MODE":                       "external",
		"TRSTCTL_POSTGRES_DSN":                        "postgres://u:p@h:5432/db?sslmode=require",
		"TRSTCTL_NATS_MODE":                           "external",
		"TRSTCTL_NATS_URL":                            "tls://h:4222",
		"TRSTCTL_NATS_NKEY_SEED_FILE":                 "/run/secrets/test-nats.seed",
		"TRSTCTL_NATS_EVENT_AUTH_KEY_FILE":            "/run/secrets/test-events-auth.key",
		"TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND":           "/usr/local/bin/trstctl-sign-approve",
		"TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "false",
		"TRSTCTL_SECRETS_KEK_FILE":                    "/etc/trstctl/kek.bin",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Secrets.KEKFile != "/etc/trstctl/kek.bin" {
		t.Errorf("secrets.kek_file = %q, want the env override", cfg.Secrets.KEKFile)
	}
}

func TestSecretsGitleaksEnvOverride(t *testing.T) {
	repositories, rules := t.TempDir(), t.TempDir()
	env := map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"TRSTCTL_POSTGRES_MODE":                       "external",
		"TRSTCTL_POSTGRES_DSN":                        "postgres://u:p@h:5432/db?sslmode=require",
		"TRSTCTL_NATS_MODE":                           "external",
		"TRSTCTL_NATS_URL":                            "tls://h:4222",
		"TRSTCTL_NATS_NKEY_SEED_FILE":                 "/run/secrets/test-nats.seed",
		"TRSTCTL_NATS_EVENT_AUTH_KEY_FILE":            "/run/secrets/test-events-auth.key",
		"TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND":           "/usr/local/bin/trstctl-sign-approve",
		"TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "false",
		"TRSTCTL_SECRETS_GITLEAKS_BIN":                "/opt/trstctl/tools/gitleaks",
		"TRSTCTL_SECRETS_SCAN_ROOTS":                  repositories + "," + rules,
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Secrets.GitleaksBin != "/opt/trstctl/tools/gitleaks" {
		t.Errorf("secrets.gitleaks_bin = %q, want the env override", cfg.Secrets.GitleaksBin)
	}
	if len(cfg.Secrets.ScanRoots) != 2 || cfg.Secrets.ScanRoots[0] != repositories || cfg.Secrets.ScanRoots[1] != rules {
		t.Errorf("secrets.scan_roots = %#v, want the two configured roots", cfg.Secrets.ScanRoots)
	}
}

// CR-090. Operator roots cannot cover the shared staging directory.
func TestSecretsScanRootsExcludeProcessTemporaryTree(t *testing.T) {
	allowed := t.TempDir()
	for _, path := range []string{os.TempDir(), filepath.Dir(os.TempDir())} {
		cfg := config.Default()
		cfg.Secrets.ScanRoots = []string{allowed, path}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "secrets.scan_roots") {
			t.Errorf("Validate accepted a scan root covering process temp: %v", err)
		}
	}
	cfg := config.Default()
	cfg.Secrets.ScanRoots = []string{allowed}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate rejected an isolated scan root: %v", err)
	}
}

func TestBuiltinMachineTokenEnvOverride(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- fabricated fixture path/identifiers; no credential value is present (CWE-798)
		"TRSTCTL_POSTGRES_MODE":                       "external",
		"TRSTCTL_POSTGRES_DSN":                        "postgres://u:p@h:5432/db?sslmode=require",
		"TRSTCTL_NATS_MODE":                           "external",
		"TRSTCTL_NATS_URL":                            "tls://h:4222",
		"TRSTCTL_NATS_NKEY_SEED_FILE":                 "/run/secrets/test-nats.seed",
		"TRSTCTL_NATS_EVENT_AUTH_KEY_FILE":            "/run/secrets/test-events-auth.key",
		"TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND":           "/usr/local/bin/trstctl-sign-approve",
		"TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "false",
		"TRSTCTL_SECRETS_AUTH_SECRET_FILE":            "/run/secrets/machine-auth.bin",
		"TRSTCTL_SECRETS_AUTH_TOKEN_TENANT_ID":        "11111111-1111-1111-1111-111111111111",
		"TRSTCTL_SECRETS_AUTH_TOKEN_SCOPES":           "secrets:read,certs:read",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Secrets.AuthTokenTenantID != env["TRSTCTL_SECRETS_AUTH_TOKEN_TENANT_ID"] {
		t.Fatalf("auth token tenant = %q", cfg.Secrets.AuthTokenTenantID)
	}
	if got := strings.Join(cfg.Secrets.AuthTokenScopes, ","); got != "secrets:read,certs:read" {
		t.Fatalf("auth token scopes = %q", got)
	}
}

func TestTenantSealLocalWrapperEnvOverride(t *testing.T) {
	env := map[string]string{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		"TRSTCTL_POSTGRES_MODE":                       "external",
		"TRSTCTL_POSTGRES_DSN":                        "postgres://u:p@h:5432/db?sslmode=require",
		"TRSTCTL_NATS_MODE":                           "external",
		"TRSTCTL_NATS_URL":                            "tls://h:4222",
		"TRSTCTL_NATS_NKEY_SEED_FILE":                 "/run/secrets/test-nats.seed",
		"TRSTCTL_NATS_EVENT_AUTH_KEY_FILE":            "/run/secrets/test-events-auth.key",
		"TRSTCTL_SIGNER_AUTH_TOKEN_COMMAND":           "/usr/local/bin/trstctl-sign-approve",
		"TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER": "false",
		"TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_ID":        "operator-a",
		"TRSTCTL_TENANT_SEAL_LOCAL_WRAPPER_FILE":      "/custody/operator-a.key",
		"TRSTCTL_IDEMPOTENCY_RESULT_FLEET_READY":      "true",
		"TRSTCTL_SECRET_ROTATION_HISTORY_FLEET_READY": "true",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Secrets.TenantSealLocalWrappers) != 1 ||
		cfg.Secrets.TenantSealLocalWrappers[0].ID != "operator-a" ||
		cfg.Secrets.TenantSealLocalWrappers[0].File != "/custody/operator-a.key" ||
		len(cfg.Secrets.TenantSealLocalWrappers[0].AllowedTenants) != 0 {
		t.Fatalf("tenant seal wrappers = %#v", cfg.Secrets.TenantSealLocalWrappers)
	}
	if !cfg.Secrets.IdempotencyResultFleetReady {
		t.Fatal("idempotency result fleet-ready assertion was not loaded")
	}
	if !cfg.Secrets.SecretRotationHistoryFleetReady {
		t.Fatal("secret-rotation history fleet-ready assertion was not loaded")
	}
}

func TestTenantSealLocalWrapperConfigFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wrappers []config.TenantSealLocalWrapper
	}{
		{name: "missing id", wrappers: []config.TenantSealLocalWrapper{{File: "/key"}}},
		{name: "untrimmed id", wrappers: []config.TenantSealLocalWrapper{{ID: " a ", File: "/key"}}},
		{name: "missing file", wrappers: []config.TenantSealLocalWrapper{{ID: "a"}}},
		{name: "duplicate id", wrappers: []config.TenantSealLocalWrapper{{ID: "a", File: "/a"}, {ID: "a", File: "/b"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Secrets.TenantSealLocalWrappers = tc.wrappers
			if err := cfg.Validate(); err == nil {
				t.Fatal("Validate accepted invalid tenant-seal wrapper configuration")
			}
		})
	}
}

// OD-10: the control plane's kms wrapper allowlist loads from the
// environment, and a malformed one, or one naming a pkcs11 wrapper's ID,
// fails closed.
func TestTenantSealKMSWrapperConfigOD10(t *testing.T) {
	env := map[string]string{"TRSTCTL_TENANT_SEAL_KMS_WRAPPER_ID": "kms-a"}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Secrets.TenantSealKMSWrappers) != 1 || cfg.Secrets.TenantSealKMSWrappers[0].ID != "kms-a" {
		t.Fatalf("kms wrappers = %#v", cfg.Secrets.TenantSealKMSWrappers)
	}
	for name, tc := range map[string]struct {
		kms    []config.TenantSealKMSWrapper
		pkcs11 []config.TenantSealPKCS11Wrapper
	}{
		"missing id":            {kms: []config.TenantSealKMSWrapper{{}}},
		"untrimmed id":          {kms: []config.TenantSealKMSWrapper{{ID: "kms-a "}}},
		"long id":               {kms: []config.TenantSealKMSWrapper{{ID: strings.Repeat("k", 129)}}},
		"duplicate id":          {kms: []config.TenantSealKMSWrapper{{ID: "kms-a"}, {ID: "kms-a"}}},
		"a pkcs11 wrapper's id": {kms: []config.TenantSealKMSWrapper{{ID: "shared"}}, pkcs11: []config.TenantSealPKCS11Wrapper{{ID: "shared"}}},
	} {
		cfg := config.Default()
		cfg.Secrets.TenantSealKMSWrappers = tc.kms
		cfg.Secrets.TenantSealPKCS11Wrappers = tc.pkcs11
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate accepted the kms wrapper allowlist", name)
		}
	}
}

// A123: the control plane's pkcs11 wrapper allowlist and the signer's tenant
// KEK file load from the environment, and a malformed allowlist fails closed.
func TestTenantSealPKCS11WrapperConfig(t *testing.T) {
	env := map[string]string{
		"TRSTCTL_TENANT_SEAL_PKCS11_WRAPPER_ID": "hsm-a",
		"TRSTCTL_SIGNER_TENANT_KEK_CONFIG":      "/etc/trstctl/tenant-kek.json",
	}
	cfg, err := config.Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Secrets.TenantSealPKCS11Wrappers) != 1 || cfg.Secrets.TenantSealPKCS11Wrappers[0].ID != "hsm-a" {
		t.Fatalf("pkcs11 wrappers = %#v", cfg.Secrets.TenantSealPKCS11Wrappers)
	}
	if cfg.Signer.TenantKEKConfig != "/etc/trstctl/tenant-kek.json" {
		t.Fatalf("signer tenant KEK config = %q", cfg.Signer.TenantKEKConfig)
	}
	for name, wrappers := range map[string][]config.TenantSealPKCS11Wrapper{
		"missing id":   {{}},
		"untrimmed id": {{ID: " hsm-a"}},
		"long id":      {{ID: strings.Repeat("h", 129)}},
		"duplicate id": {{ID: "hsm-a"}, {ID: "hsm-a"}},
	} {
		cfg := config.Default()
		cfg.Secrets.TenantSealPKCS11Wrappers = wrappers
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate accepted the pkcs11 wrapper allowlist", name)
		}
	}
}
