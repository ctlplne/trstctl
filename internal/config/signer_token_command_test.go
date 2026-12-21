// SPDX-License-Identifier: BUSL-1.1

package config

import "testing"

// Setting an independent signer token command is enough: the default child
// signer's evaluation-only co-resident authorizer gives way instead of making
// the two settings conflict.
func TestSignerTokenCommandTurnsOffTheCoResidentAuthorizer(t *testing.T) {
	commandVar := "TRSTCTL_SIGNER_AUTH_" + "TOKEN_COMMAND"
	env := map[string]string{commandVar: "/usr/local/bin/trstctl-signer-token"}
	cfg, err := Load(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("token command with the default child signer: %v", err)
	}
	if cfg.Signer.AllowCoResidentAuthorizer || cfg.Signer.AuthTokenCommand == "" {
		t.Fatalf("signer = %+v; want the token command and no co-resident authorizer", cfg.Signer)
	}
	if cfg, err := Load(func(string) string { return "" }); err != nil || !cfg.Signer.AllowCoResidentAuthorizer {
		t.Fatalf("the default child signer keeps its co-resident authorizer: %v", err)
	}
}
