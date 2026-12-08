// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"
	"time"
)

func TestSetupConfigDefaultsEnvAndValidation(t *testing.T) {
	c := Default()
	if c.Setup.FirstRun != "auto" || c.Setup.PrintLink != "auto" || c.Setup.LinkFile != "data/setup/first-admin-link.txt" {
		t.Fatalf("defaults = %+v", c.Setup)
	}
	if d, err := c.Setup.SecretTTLDuration(); err != nil || d != time.Hour {
		t.Fatalf("ttl = %v %v", d, err)
	}
	env := map[string]string{
		"TRSTCTL_SETUP_FIRST_RUN": "off", "TRSTCTL_SETUP_SECRET_TTL": "90m", "TRSTCTL_SETUP_PRINT_LINK": "always",
		"TRSTCTL_SETUP_SECRET_FILE": "/run/secrets/setup", "TRSTCTL_SETUP_LINK_FILE": "/x/link",
	}
	got, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	want := Setup{FirstRun: "off", SecretTTL: "90m", PrintLink: "always", SecretFile: "/run/secrets/setup", LinkFile: "/x/link"}
	if got.Setup != want {
		t.Fatalf("setup = %+v", got.Setup)
	}
	for name, mutate := range map[string]func(*Config){
		"first_run": func(c *Config) { c.Setup.FirstRun = "sometimes" },
		"print":     func(c *Config) { c.Setup.PrintLink = "loud" },
		"ttl parse": func(c *Config) { c.Setup.SecretTTL = "soon" },
		"ttl max":   func(c *Config) { c.Setup.SecretTTL = "25h" },
		"ttl min":   func(c *Config) { c.Setup.SecretTTL = "10s" },
		"link file": func(c *Config) { c.Setup.LinkFile = "" },
	} {
		c := Default()
		mutate(c)
		if len(validateSetupConfig(c)) == 0 {
			t.Fatalf("%s: accepted", name)
		}
	}
	ok := Default()
	ok.Setup.SecretTTL = "24h"
	if errs := validateSetupConfig(ok); len(errs) != 0 {
		t.Fatalf("24h refused: %v", errs)
	}
}

func TestEffectiveAuthSessionSecretFileFollowsMovedState(t *testing.T) {
	c := Default()
	if got := c.EffectiveAuthSessionSecretFile(); got != DefaultAuthSessionSecretFile {
		t.Fatalf("untouched default = %q, want %q", got, DefaultAuthSessionSecretFile)
	}
	c.CA.CertFile = "/var/lib/trstctl/ca/issuing-ca.crt"
	if got, want := c.EffectiveAuthSessionSecretFile(), "/var/lib/trstctl/ca/session.secret"; got != want {
		t.Fatalf("with the CA certificate moved = %q, want %q", got, want)
	}
	c.Auth.SessionSecretFile = "/run/secrets/session.secret"
	if got := c.EffectiveAuthSessionSecretFile(); got != "/run/secrets/session.secret" {
		t.Fatalf("an explicit path must win, got %q", got)
	}
}
