// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/config"
)

func TestCredentialFileRefDropsOneTrailingLineBreakOfASingleValue(t *testing.T) {
	for name, tc := range map[string]struct{ content, want string }{
		"no break":         {"tok-1", "tok-1"},
		"lf":               {"tok-1\n", "tok-1"},
		"crlf":             {"tok-1\r\n", "tok-1"},
		"only one":         {"tok-1\n\n", "tok-1\n\n"},
		"multi-line PEM":   {"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"},
		"inner space kept": {" tok 1 \n", " tok 1 "},
	} {
		t.Run(name, func(t *testing.T) {
			ref := writeServedCredentialFile(t, "credential", tc.content)
			buf, err := integrationCredentialResolver{}.resolve(t.Context(), servedTestTenant, ref)
			if err != nil {
				t.Fatal(err)
			}
			defer buf.Destroy()
			if got := string(buf.Bytes()); got != tc.want {
				t.Fatalf("resolved %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVaultSyncTargetAuthenticatesWithATokenFileEndingInALineBreak(t *testing.T) {
	const token = "vault-newline-token" // #nosec G101 -- fabricated fixture credential; no value is real (CWE-798)
	for name, ending := range map[string]string{"lf": "\n", "crlf": "\r\n"} {
		t.Run(name, func(t *testing.T) {
			emulator := newScopedKVEmulator(t, token)
			pusher := newConfiguredSyncPusher(config.SecretSyncTargetConfig{
				TenantID: servedTestTenant, ID: "kv", Type: "vault-kv-v2", Endpoint: emulator.server.URL,
				Mount: "kv", PathPrefix: "apps", Field: "value", AllowInsecureLoopback: true,
				TokenRef: writeServedCredentialFile(t, "vault-token", token+ending),
			}, integrationCredentialResolver{}, nil, nil, nil, nil)
			if err := pusher.Push(t.Context(), "app", []byte("secret-value")); err != nil {
				t.Fatalf("push with a token file ending in a line break: %v", err)
			}
			if got, ok := emulator.raw("app"); !ok || got != "secret-value" {
				t.Fatalf("emulator holds (%q,%t), want the pushed value", got, ok)
			}
		})
	}
}
