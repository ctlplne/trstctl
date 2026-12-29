// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// The ACME validation settings are off by default, load from the environment,
// and are validated like the other private-egress settings: a range must lie in
// private or loopback space and must be a network address.
func TestACMEValidationSettingsLoadAndValidate(t *testing.T) {
	var protocols Protocols
	applyProtocolsEnv(func(key string) string {
		switch key {
		case "TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS":
			return "172.28.0.0/24, 127.0.0.0/8"
		case "TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER":
			return "172.28.0.53:53"
		}
		return ""
	}, &protocols)
	if len(protocols.ACMEValidation.PrivateCIDRs) != 2 || protocols.ACMEValidation.Resolver != "172.28.0.53:53" {
		t.Fatalf("settings were not loaded: %+v", protocols.ACMEValidation)
	}
	cfg := Default()
	cfg.Protocols.ACMEValidation = protocols.ACMEValidation
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a valid configuration was refused: %v", err)
	}
	if len(Default().Protocols.ACMEValidation.PrivateCIDRs) != 0 || Default().Protocols.ACMEValidation.Resolver != "" {
		t.Fatal("private validation must be off by default")
	}
	for _, bad := range []string{"0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "169.254.169.254/32", "10.1.2.3/8", "not-a-cidr"} {
		cfg := Default()
		cfg.Protocols.ACMEValidation.PrivateCIDRs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Errorf("private_cidrs admitted %q", bad)
		}
	}
	for _, bad := range []string{"10.0.0.53", "10.0.0.53:0", "10.0.0.53:70000", ":53", "host:port"} {
		cfg := Default()
		cfg.Protocols.ACMEValidation.Resolver = bad
		if err := cfg.Validate(); err == nil {
			t.Errorf("resolver admitted %q", bad)
		}
	}
}

// SCEP over plain HTTP rides on the publication listener, so the setting
// without that listener, or without SCEP, is refused at load.
func TestSCEPPlainHTTPNeedsTheListenerAndSCEP(t *testing.T) {
	cfg := Default()
	cfg.Protocols.SCEPPlainHTTP = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("scep_plain_http without ca.publication_http_addr was accepted")
	}
	cfg.CA.PublicationHTTPAddr = ":8080"
	if err := cfg.Validate(); err == nil {
		t.Fatal("scep_plain_http without SCEP enabled was accepted")
	}
	cfg.Protocols.SCEP = ProtocolToggle{Enabled: true, TenantID: "11111111-1111-1111-1111-111111111111"}
	cfg.Protocols.RAKeyFile = "data/protocols/ra-transport.key"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("scep_plain_http with the listener and SCEP was refused: %v", err)
	}
	var protocols Protocols
	applyProtocolsEnv(func(key string) string {
		if key == "TRSTCTL_PROTOCOLS_SCEP_PLAIN_HTTP" {
			return "true"
		}
		return ""
	}, &protocols)
	if !protocols.SCEPPlainHTTP || Default().Protocols.SCEPPlainHTTP {
		t.Fatal("the setting must load from the environment and default to off")
	}
}
