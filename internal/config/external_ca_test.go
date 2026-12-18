// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const externalCATestTenantID = "d0d00000-0000-4000-8000-000000000101"

func TestVaultRecoveryTarget(t *testing.T) {
	good := ExternalCAConfig{ID: "upstream", Type: "vaultpki", Name: "Vault PKI", TenantID: externalCATestTenantID, Endpoint: "https://vault.example:8200", BearerTokenRef: upstreamDVFixtureSecretRef, Mount: "org/pki", Role: "orders-1", VaultRecovery: &VaultRecoveryConfig{Directory: t.TempDir(), Device: "file", AccessorHMAC: "hmac-sha256:" + strings.Repeat("a", 64)}}
	if err := ValidateExternalCAs([]ExternalCAConfig{good}); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*ExternalCAConfig){
		"query":         func(c *ExternalCAConfig) { c.Endpoint += "?redirect" },
		"fragment":      func(c *ExternalCAConfig) { c.Endpoint += "#x" },
		"prefix":        func(c *ExternalCAConfig) { c.Endpoint += "/other" },
		"plaintext":     func(c *ExternalCAConfig) { c.Endpoint = "http://vault.example"; c.Network.AllowInsecureHTTP = true },
		"userinfo":      func(c *ExternalCAConfig) { c.Endpoint = "https://caller@vault.example" },
		"traversal":     func(c *ExternalCAConfig) { c.Mount = "org/../sys" },
		"reserved":      func(c *ExternalCAConfig) { c.Mount = "sys/audit-hash" },
		"empty segment": func(c *ExternalCAConfig) { c.Mount = "org//pki" },
		"encoded":       func(c *ExternalCAConfig) { c.Role = "web%2Fother" },
		"role":          func(c *ExternalCAConfig) { c.Role = "../other" },
		"audit":         func(c *ExternalCAConfig) { c.VaultRecovery.Device = "../file" },
		"directory":     func(c *ExternalCAConfig) { c.VaultRecovery.Directory = "relative" },
		"other CA":      func(c *ExternalCAConfig) { c.Type = "smallstep" },
		"unpinned":      func(c *ExternalCAConfig) { c.VaultRecovery.AccessorHMAC = "" },
	} {
		t.Run(name, func(t *testing.T) {
			c := good
			policy := *good.VaultRecovery
			c.VaultRecovery = &policy
			change(&c)
			if errs := validateExternalCAFieldScope("test", c); len(errs) == 0 {
				t.Fatal("accepted an unsafe recovery target")
			}
		})
	}
}

func TestExternalCAConfigRequiresTenantBinding(t *testing.T) {
	for _, tenantID := range []string{"", "not-a-uuid", "00000000-0000-0000-0000-000000000000"} {
		err := ValidateExternalCAs([]ExternalCAConfig{{
			ID: "upstream", Type: "digicert", Name: "Upstream", TenantID: tenantID,
			Endpoint: "https://ca.example", APIKeyRef: upstreamDVFixtureSecretRef,
		}})
		if err == nil || !strings.Contains(err.Error(), "tenant_id") {
			t.Fatalf("tenant binding %q error=%v, want tenant_id validation", tenantID, err)
		}
	}
}

func TestValidateExternalCAsAcceptsEveryCompiledProvider(t *testing.T) {
	const secretRef = "file:/var/lib/trstctl/secrets/upstream" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
	mtls := ExternalCANetworkConfig{
		RootCAFile: "/var/lib/trstctl/ca.pem", ClientCertFile: "/var/lib/trstctl/client.pem", ClientKeyFile: "/var/lib/trstctl/client-key.pem",
	}
	items := []ExternalCAConfig{
		{ID: "adcs", Type: "adcs", Name: "ADCS", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer"},
		{ID: "adcs-kerberos", Type: "adcs", Name: "ADCS Kerberos", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer",
			KerberosRealm: "CORP.EXAMPLE", KerberosPrincipal: "svc-trstctl", KerberosKDCs: []string{"dc1.corp.example:88"}, KerberosKeytabRef: "file:/var/lib/trstctl/svc.keytab"}, // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{ID: "awspca", Type: "awspca", Name: "AWS PCA", Endpoint: "https://acm-pca.us-east-1.amazonaws.com", Region: "us-east-1", CertificateAuthorityARN: "arn:aws:acm-pca:us-east-1:123:certificate-authority/id", AccessKeyID: "AKID", SecretAccessKeyRef: secretRef},
		{ID: "azurekv", Type: "azurekv", Name: "Azure KV", TenantID: "d0d00000-0000-4000-8000-000000000101", Endpoint: "https://vault.vault.azure.net", ManagedKeyRef: "https://vault.vault.azure.net/keys/issuing-ca/version-1", CACertFile: "/var/lib/trstctl/azure-ca.pem"},
		{ID: "digicert", Type: "digicert", Name: "DigiCert", Endpoint: "https://www.digicert.com", APIKeyRef: secretRef},
		{ID: "ejbca", Type: "ejbca", Name: "EJBCA", Endpoint: "https://ejbca.example", BearerTokenRef: secretRef, CAName: "Issuing CA", CertificateProfile: "TLS", EndEntityProfile: "TLS"},
		{ID: "entrust", Type: "entrust", Name: "Entrust", Endpoint: "https://entrust.example", CAID: "root", Network: mtls},
		{ID: "gcpcas", Type: "gcpcas", Name: "GCP CAS", Endpoint: "https://privateca.googleapis.com", CAPool: "projects/p/locations/l/caPools/pool", BearerTokenRef: secretRef},
		{ID: "globalsign", Type: "globalsign", Name: "GlobalSign", Endpoint: "https://emea.api.hvca.globalsign.com:8443", Network: mtls, APIKeyRef: secretRef, APISecretRef: secretRef},
		{ID: "letsencrypt", Type: "letsencrypt", Name: "Let's Encrypt", DirectoryURL: "https://acme-v02.api.letsencrypt.org/directory"},
		{ID: "sectigo", Type: "sectigo", Name: "Sectigo", Endpoint: "https://cert-manager.com", Login: "operator", PasswordRef: secretRef, CustomerURI: "customer", OrgID: 1, CertType: 2},
		{ID: "shellca", Type: "shellca", Name: "Shell CA", Command: "/usr/local/bin/ca-signer", EnvRefs: map[string]string{"CA_TOKEN": secretRef}},
		{ID: "smallstep", Type: "smallstep", Name: "Smallstep", Endpoint: "https://step-ca.example:9000", ProvisionerName: "trstctl", ProvisionerKeyRef: secretRef},
		{ID: "vaultpki", Type: "vaultpki", Name: "Vault PKI", Endpoint: "https://vault.example:8200", BearerTokenRef: secretRef, Mount: "pki", Role: "workload"},
		{ID: "venafi", Type: "venafi", Name: "Venafi", Endpoint: "https://tpp.example", AccessTokenRef: secretRef, PolicyDN: `\VED\Policy\trstctl`},
	}
	for i := range items {
		if items[i].TenantID == "" {
			items[i].TenantID = externalCATestTenantID
		}
	}
	if err := ValidateExternalCAs(items); err != nil {
		t.Fatalf("ValidateExternalCAs: %v", err)
	}
}

func TestValidateExternalCAsFailsClosed(t *testing.T) {
	tests := []struct {
		name string
		item ExternalCAConfig
		want string
	}{
		{"unknown", ExternalCAConfig{ID: "x", Type: "made-up", Name: "x"}, "not a built-in"},
		{"duplicate", ExternalCAConfig{ID: "same", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "file:/safe/key"}, "duplicated"}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"inline-secret", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "plaintext"}, "file:/absolute/path"},
		{"plain-http", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "http://ca.example", APIKeyRef: "file:/safe/key"}, "must use https"},                                                                                                                                                                                                                                   // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"non-loopback-insecure-opt-in", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "http://10.0.0.8", APIKeyRef: "file:/safe/key", Network: ExternalCANetworkConfig{AllowInsecureHTTP: true}}, "loopback"},                                                                                                                                                              // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"unused-insecure-opt-in", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "file:/safe/key", Network: ExternalCANetworkConfig{AllowInsecureHTTP: true}}, "requires an HTTP loopback endpoint"},                                                                                                                                       // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"adcs-basic-over-loopback-http", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "http://127.0.0.1:8080", CAConfig: `HOST\CA`, Template: "WebServer", Username: "operator", PasswordRef: "file:/safe/key", Network: ExternalCANetworkConfig{AllowInsecureHTTP: true}}, "password_ref requires an https endpoint"},                                                        // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"adcs-kerberos-and-password", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", Username: "operator", PasswordRef: "file:/safe/key", KerberosRealm: "CORP.EXAMPLE", KerberosPrincipal: "svc", KerberosKDCs: []string{"dc1:88"}, KerberosKeytabRef: "file:/safe/keytab"}, "mutually exclusive"}, // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"adcs-kerberos-without-kdc", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", KerberosRealm: "CORP.EXAMPLE", KerberosPrincipal: "svc", KerberosKeytabRef: "file:/safe/keytab"}, "kerberos_kdcs"},                                                                                              // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"adcs-kerberos-inline-keytab", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", KerberosRealm: "CORP.EXAMPLE", KerberosPrincipal: "svc", KerberosKDCs: []string{"dc1:88"}, KerberosKeytabRef: "BQIAAAA"}, "file:/absolute/path"},                                                              // #nosec G101 -- a deliberately malformed reference the validator must refuse; no credential (CWE-798)
		{"adcs-kerberos-without-realm", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", KerberosPrincipal: "svc", KerberosKDCs: []string{"dc1:88"}, KerberosKeytabRef: "file:/safe/keytab"}, "kerberos_realm"},                                                                                        // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"adcs-revocation-relay-without-tenant", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", RevocationRelay: "dc-relay-01"}, "requires tenant_id"},
		{"adcs-revocation-relay-path-name", ExternalCAConfig{ID: "a", Type: "adcs", Name: "a", TenantID: "11111111-1111-1111-1111-111111111111", Endpoint: "https://adcs.example/certsrv", CAConfig: `HOST\CA`, Template: "WebServer", RevocationRelay: "dc-relay/role/admin"}, "enrolled common name"},
		{"revocation-relay-on-non-adcs", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "file:/safe/key", RevocationRelay: "dc-relay-01"}, "applies only to adcs"}, // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"entrust-without-mtls", ExternalCAConfig{ID: "e", Type: "entrust", Name: "e", Endpoint: "http://ca.example", CAID: "ca", Network: ExternalCANetworkConfig{AllowInsecureHTTP: true}}, "requires a network mTLS identity"},
		{"unbounded-private", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://10.0.0.4", APIKeyRef: "file:/safe/key", Network: ExternalCANetworkConfig{AllowPrivateEndpoint: true}}, "requires private_egress_cidrs"}, // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		{"eab-key-id-without-ref", ExternalCAConfig{ID: "le", Type: "letsencrypt", Name: "le", DirectoryURL: "https://acme.example/directory", EABKeyID: "kid-1"}, "must be set together"},                                                      // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"eab-ref-without-key-id", ExternalCAConfig{ID: "le", Type: "letsencrypt", Name: "le", DirectoryURL: "https://acme.example/directory", EABHMACKeyRef: "file:/safe/eab"}, "must be set together"},                                        // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"eab-inline-secret", ExternalCAConfig{ID: "le", Type: "letsencrypt", Name: "le", DirectoryURL: "https://acme.example/directory", EABKeyID: "kid-1", EABHMACKeyRef: "plaintext"}, "file:/absolute/path"},                                // #nosec G101 -- a deliberately malformed reference the validator must refuse; no credential (CWE-798)
		{"eab-on-non-acme", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "file:/safe/key", EABKeyID: "kid-1", EABHMACKeyRef: "file:/safe/eab"}, "apply only to ACME"},                      // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
		{"partial-mtls", ExternalCAConfig{ID: "e", Type: "entrust", Name: "e", Endpoint: "https://ca.example", CAID: "ca", Network: ExternalCANetworkConfig{ClientCertFile: "/safe/client.pem"}}, "must be set together"},
		{"ari-issuer-key-id-not-hex", ExternalCAConfig{ID: "le", Type: "letsencrypt", Name: "le", DirectoryURL: "https://acme.example/directory", ARIIssuerKeyIDs: []string{"not-hex-at-all"}}, "ari_issuer_key_ids[0]"},
		{"ari-issuer-key-id-short", ExternalCAConfig{ID: "le", Type: "letsencrypt", Name: "le", DirectoryURL: "https://acme.example/directory", ARIIssuerKeyIDs: []string{"abcd"}}, "8 to 64 bytes"},
		{"ari-issuer-key-ids-on-non-acme", ExternalCAConfig{ID: "d", Type: "digicert", Name: "d", Endpoint: "https://ca.example", APIKeyRef: "file:/safe/key", ARIIssuerKeyIDs: []string{"0011223344556677"}}, "ari_issuer_key_ids applies only to ACME"}, // #nosec G101 -- fabricated fixture reference, no credential (CWE-798)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			items := []ExternalCAConfig{tc.item}
			if tc.name == "duplicate" {
				items = append(items, tc.item)
			}
			err := ValidateExternalCAs(items)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestValidateExternalCAsAllowsExplicitLoopbackHTTPEmulator(t *testing.T) {
	err := ValidateExternalCAs([]ExternalCAConfig{{ // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)
		ID: "d", Type: "digicert", Name: "d", TenantID: externalCATestTenantID, Endpoint: "http://127.0.0.1:18080", APIKeyRef: "file:/safe/key",
		Network: ExternalCANetworkConfig{AllowInsecureHTTP: true},
	}})
	if err != nil {
		t.Fatalf("loopback emulator config: %v", err)
	}
}

func TestExternalCAProviderIDsAreStableAndComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, typ := range ExternalCATypes {
		if typ == "" || seen[typ] {
			t.Fatalf("invalid ExternalCATypes entry %q", typ)
		}
		seen[typ] = true
	}
	if len(seen) != 14 {
		t.Fatalf("compiled external CA types = %d, want 14: %v", len(seen), ExternalCATypes)
	}
}

// upstreamDVFixtureSecretRef is a fabricated reference: the validator needs the
// file: shape, and no value here is real.
const upstreamDVFixtureSecretRef = "file:/var/lib/trstctl/secrets/upstream" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)

// Upstream DV cannot be half-configured (epic B7).
//
// The CAA check asks whether a domain's policy authorizes the authority about
// to issue. Against an empty issuer it authorizes every CA while looking like a
// control — so the configuration that would produce that state is refused at
// load, not handled at solve time. Refusing at load is what makes the runtime
// check's "this is a bug, not a supported state" comment true.
func TestUpstreamDNS01RequiresTheAuthoritysCAAIssuer(t *testing.T) {
	err := ValidateExternalCAs([]ExternalCAConfig{{
		ID: "le", Type: "letsencrypt", Name: "Let's Encrypt", TenantID: externalCATestTenantID,
		DirectoryURL:  "https://acme-v02.api.letsencrypt.org/directory",
		UpstreamDNS01: true,
	}})
	if err == nil {
		t.Fatal("upstream DV was accepted with no CAA issuer domain; the CAA check it implies " +
			"would authorize every issuer")
	}
	if !strings.Contains(err.Error(), "caa_issuer_domain") {
		t.Errorf("error = %v; it must name the field an operator has to set", err)
	}

	ok := ValidateExternalCAs([]ExternalCAConfig{{
		ID: "le", Type: "letsencrypt", Name: "Let's Encrypt", TenantID: externalCATestTenantID,
		DirectoryURL:  "https://acme-v02.api.letsencrypt.org/directory",
		UpstreamDNS01: true, CAAIssuerDomain: "letsencrypt.org",
	}})
	if ok != nil {
		t.Fatalf("a complete upstream DV config was rejected: %v", ok)
	}
}

// Upstream DV on an authority that cannot use it is refused rather than
// ignored.
//
// An operator who writes upstream_dns01 on, say, their Venafi entry has stated
// an intent this platform cannot carry out. Accepting the file and dropping the
// field would leave them believing validation is automated right up until the
// reuse window closes — which is the failure the whole epic exists to remove,
// reintroduced through configuration. DigiCert and Sectigo can since A165.
func TestUpstreamDNS01IsRefusedOnAuthoritiesThatCannotDoIt(t *testing.T) {
	err := ValidateExternalCAs([]ExternalCAConfig{{
		ID: "vn", Type: "venafi", Name: "Venafi",
		Endpoint: "https://example.test", AccessTokenRef: upstreamDVFixtureSecretRef, PolicyDN: `\VED\Policy\trstctl`,
		UpstreamDNS01: true, CAAIssuerDomain: "venafi.com",
	}})
	if err == nil {
		t.Fatal("upstream DV was silently accepted on an authority with no solver; the operator " +
			"would believe DCV is automated when nothing will ever publish a record")
	}
	if !strings.Contains(err.Error(), "upstream_dns01") {
		t.Errorf("error = %v, want the ignored-field reason naming the flag", err)
	}
}

// A165: DigiCert and Sectigo complete their DNS TXT domain validation through
// the same upstream DV consent, and like an ACME authority they need their own
// CAA identifier.
func TestUpstreamDNS01IsAcceptedForVendorsWithDNSValidation(t *testing.T) {
	vendors := map[string]ExternalCAConfig{
		"digicert": {ID: "dc", Type: "digicert", Name: "DigiCert", TenantID: externalCATestTenantID, Endpoint: "https://example.test", APIKeyRef: upstreamDVFixtureSecretRef},
		"sectigo": {ID: "sc", Type: "sectigo", Name: "Sectigo", TenantID: externalCATestTenantID, Endpoint: "https://example.test", Login: "scm", PasswordRef: upstreamDVFixtureSecretRef,
			CustomerURI: "corp", OrgID: 1, CertType: 2},
	}
	for kind, item := range vendors {
		item.UpstreamDNS01, item.CAAIssuerDomain = true, kind+".com"
		if err := ValidateExternalCAs([]ExternalCAConfig{item}); err != nil {
			t.Errorf("%s with upstream_dns01 and its CAA identifier: %v", kind, err)
		}
		item.CAAIssuerDomain = ""
		if err := ValidateExternalCAs([]ExternalCAConfig{item}); err == nil || !strings.Contains(err.Error(), "caa_issuer_domain") {
			t.Errorf("%s with upstream_dns01 and no CAA identifier = %v; want caa_issuer_domain required", kind, err)
		}
	}
}

// A165-L4: dcv_timeout bounds a DigiCert or Sectigo authority's wait for
// its DNS validation: a duration from 10s to 1h, only with upstream_dns01 on
// those two.
func TestDCVTimeoutIsBoundedAndScopedA165L4(t *testing.T) {
	base := ExternalCAConfig{ID: "dc", Type: "digicert", Name: "DigiCert", TenantID: externalCATestTenantID, Endpoint: "https://example.test", APIKeyRef: upstreamDVFixtureSecretRef,
		UpstreamDNS01: true, CAAIssuerDomain: "digicert.com", DCVTimeout: "15m"}
	if err := ValidateExternalCAs([]ExternalCAConfig{base}); err != nil {
		t.Fatalf("a 15m dcv_timeout: %v", err)
	}
	if d, err := base.DCVTimeoutDuration(); err != nil || d != 15*time.Minute {
		t.Fatalf("dcv_timeout = %s %v", d, err)
	}
	for name, mutate := range map[string]func(*ExternalCAConfig){
		"too short":      func(c *ExternalCAConfig) { c.DCVTimeout = "5s" },
		"too long":       func(c *ExternalCAConfig) { c.DCVTimeout = "2h" },
		"not a duration": func(c *ExternalCAConfig) { c.DCVTimeout = "ten minutes" },
		"no upstream":    func(c *ExternalCAConfig) { c.UpstreamDNS01, c.CAAIssuerDomain = false, "" },
	} {
		item := base
		mutate(&item)
		if err := ValidateExternalCAs([]ExternalCAConfig{item}); err == nil || !strings.Contains(err.Error(), "dcv_timeout") {
			t.Errorf("%s = %v; want dcv_timeout refused", name, err)
		}
	}
}

func TestNativeAtlasAuthorityRequiresAnHTTPSClientIdentity(t *testing.T) {
	dir := t.TempDir()
	row := ExternalCAConfig{ID: "atlas", Name: "Regional Atlas", Type: "globalsign", TenantID: externalCATestTenantID,
		Endpoint: "https://emea.api.hvca.globalsign.com:8443", APIKeyRef: "file:" + filepath.Join(dir, "account-id"), APISecretRef: "file:" + filepath.Join(dir, "account-reference")}
	if !row.UsesGlobalSignAtlas() || ValidateExternalCAs([]ExternalCAConfig{row}) == nil {
		t.Fatal("public Atlas authority accepted without a client certificate")
	}
	row.Endpoint = "https://gateway.example.test"
	if err := ValidateExternalCAs([]ExternalCAConfig{row}); row.UsesGlobalSignAtlas() || err != nil {
		t.Fatalf("existing header gateway should retain its protocol: %v", err)
	}
	row.AtlasV2 = true
	if !row.UsesGlobalSignAtlas() || ValidateExternalCAs([]ExternalCAConfig{row}) == nil {
		t.Fatal("private Atlas protocol requires the same mTLS policy")
	}
	row.Network = ExternalCANetworkConfig{RootCAFile: filepath.Join(dir, "ca.pem"), ClientCertFile: filepath.Join(dir, "client.pem"), ClientKeyFile: filepath.Join(dir, "client.key")}
	if err := ValidateExternalCAs([]ExternalCAConfig{row}); err != nil {
		t.Fatal(err)
	}
}

func TestNativeEntrustGatewayRequiresAProfileAndHTTPS(t *testing.T) {
	row := ExternalCAConfig{ID: "entrust", Type: "entrust", Name: "CA Gateway", TenantID: externalCATestTenantID, CAID: "team", EntrustGatewayV1: true, Endpoint: "https://gateway.example.test", Network: ExternalCANetworkConfig{RootCAFile: "/ca/root.crt", ClientCertFile: "/ca/client.crt", ClientKeyFile: "/ca/client.key"}}
	if err := ValidateExternalCAs([]ExternalCAConfig{row}); err == nil || !strings.Contains(err.Error(), "profile_id") {
		t.Fatalf("missing enrollment profile: %v", err)
	}
	row.ProfileID = "web"
	if err := ValidateExternalCAs([]ExternalCAConfig{row}); err != nil {
		t.Fatal(err)
	}
	row.Endpoint = "http://gateway.example.test"
	row.Network.AllowInsecureHTTP = true
	if err := ValidateExternalCAs([]ExternalCAConfig{row}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("insecure gateway: %v", err)
	}
}
