// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

func fullNTLM() NTLM {
	return NTLM{ // #nosec G101 -- fabricated fixture paths and identifiers; the test needs the shape, no value is real (CWE-798)
		Enabled: true, HelperCommand: "/usr/bin/ntlm_auth", ServiceNames: []string{"console.adlab.test"}, SessionSecretFile: "/var/lib/trstctl/ntlm-session.secret",
		TenantMappings: []TenantMapping{{Subject: "alice@ADLAB.TEST", TenantID: "11111111-1111-4111-8111-111111111111", Roles: []string{"admin"}}},
	}
}

func TestNTLMEnabledFailsClosed(t *testing.T) {
	cases := map[string]func(*NTLM){
		"no helper":              func(n *NTLM) { n.HelperCommand = "" },
		"no service names":       func(n *NTLM) { n.ServiceNames = nil },
		"service name with path": func(n *NTLM) { n.ServiceNames = []string{"https://console.adlab.test/"} },
		"both helpers":           func(n *NTLM) { n.HelperAddress = "tcp://127.0.0.1:3101" },
		"relative command":       func(n *NTLM) { n.HelperCommand = "ntlm_auth" },
		"bad address scheme":     func(n *NTLM) { n.HelperCommand = ""; n.HelperAddress = "127.0.0.1:3101" },
		"missing session secret": func(n *NTLM) { n.SessionSecretFile = "" },
		"bad helper timeout":     func(n *NTLM) { n.HelperTimeout = "later" },
		"no tenant mapping at all": func(n *NTLM) {
			n.TenantMappings = nil
			n.AllowDefaultTenant = false
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := Default()
			n := fullNTLM()
			mut(&n)
			c.Auth.NTLM = n
			if err := c.Validate(); err == nil {
				t.Fatal("expected validation to fail closed")
			}
		})
	}
	for name, n := range map[string]NTLM{"command": fullNTLM(), "address": func() NTLM {
		n := fullNTLM()
		n.HelperCommand = ""
		n.HelperAddress = "tcp://127.0.0.1:3101"
		return n
	}()} {
		c := Default()
		c.Auth.NTLM = n
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: full NTLM config rejected: %v", name, err)
		}
	}
	c := Default()
	c.Auth.NTLM = NTLM{Enabled: false}
	if err := c.Validate(); err != nil {
		t.Fatalf("disabled NTLM must not fail validation: %v", err)
	}
}

func TestNTLMHelperAddressRequiresLocalTransport(t *testing.T) {
	for _, tc := range []struct {
		address string
		valid   bool
	}{
		{"tcp://127.0.0.1:3101", true},
		{"tcp://[::1]:3101", true},
		{"tcp://localhost:3101", true},
		{"unix:///run/trstctl/ntlm-helper.sock", true},
		{"tcp://helper.example.test:3101", false},
		{"tcp://10.0.0.8:3101", false},
		{"tcp://127.0.0.1:3101/path", false},
	} {
		t.Run(tc.address, func(t *testing.T) {
			n := fullNTLM()
			n.HelperCommand = ""
			n.HelperAddress = tc.address
			if got := n.ValidateEnabled() == nil; got != tc.valid {
				t.Fatalf("helper address valid = %t, want %t", got, tc.valid)
			}
		})
	}
}
