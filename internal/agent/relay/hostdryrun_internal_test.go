// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

func TestCaddyPlanAndExecutionRequireAnEffectiveReload(t *testing.T) {
	dir := t.TempDir()
	target := HostTargetConfig{CertPath: filepath.Join(dir, "server.pem"), KeyPath: filepath.Join(dir, "server.key")}
	raw, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	intent := DeployIntent{Connector: "caddy", Target: "edge", TargetConfig: raw}
	plan, err := hostPreflightActions("caddy", target)
	if err != nil || len(plan) != 1 || plan[0].LogicalName != "caddy" ||
		!plan[0].ArgsKnown || !slices.Equal(plan[0].LogicalArgs, []string{"reload", "--force"}) {
		t.Fatalf("preview must show the forced reload: %v, %v", plan, err)
	}
	cmd, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name        string
		pin, fixed  []string
		pass, valid bool
	}{
		{"old pin", []string{"reload"}, nil, true, false},
		{"fixed command missing force", nil, []string{"reload", "--config", "/lab/Caddyfile"}, false, false},
		{"connector arguments", nil, nil, true, true},
		{"pinned fixed command", []string{"reload", "--force"}, []string{"reload", "--config", "/lab/Caddyfile", "--force"}, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := connector.LocalOpsConfig{AllowedRoots: []string{dir}, Actions: []connector.LocalAction{{
				LogicalName: "caddy", LogicalArgs: test.pin, Command: cmd, Args: test.fixed, PassArgs: test.pass,
			}}}
			if err := requireCaddyReload(profile); (err == nil) != test.valid {
				t.Fatalf("wrong profile decision: %v", err)
			}
			if test.valid {
				return
			}
			preview, err := DryRunOnHost(t.Context(), nil, profile, intent, nil)
			if err != nil || preview.Ready || len(preview.Steps) == 0 ||
				!strings.Contains(preview.Steps[len(preview.Steps)-1].Detail, "--force") {
				t.Fatalf("expected actionable preview refusal: %+v %v", preview, err)
			}
			if _, err := ExecuteOnHost(t.Context(), profile, intent, nil); err == nil || !strings.Contains(err.Error(), "--force") {
				t.Fatalf("expected the same refusal before handling material: %v", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files after refusal: %v %v", entries, err)
			}
		})
	}
}

// HostConnectorKinds is an operator-facing capability census. Every advertised
// family must also have an effect-free preflight description; otherwise the API
// can queue a target test that this binary can deploy but cannot explain.
func TestEveryHostConnectorHasAPreflightPlan(t *testing.T) {
	target := HostTargetConfig{ // #nosec G101 -- KeystorePasswordRef is a secret-store locator, not credential material (CWE-798).
		CertPath: "/srv/trstctl/tls/site.crt", KeyPath: "/srv/trstctl/tls/site.key",
		CRTPath: "/srv/trstctl/tls/site.pem", ConfigPath: "/srv/trstctl/haproxy.cfg",
		Endpoint: "http://127.0.0.1:9901", SecretName: "edge-cert", Namespace: "payments",
		Binding: "0.0.0.0:443", Store: "MY", AppID: "{00000000-0000-0000-0000-000000000001}",
		ImportDir:       "/srv/trstctl/iis-import",
		PostfixCertPath: "/srv/trstctl/postfix/server.crt", PostfixKeyPath: "/srv/trstctl/postfix/server.key",
		DovecotCertPath: "/srv/trstctl/dovecot/server.crt", DovecotKeyPath: "/srv/trstctl/dovecot/server.key",
		KeystorePath: "/srv/trstctl/java/identity.p12", KeystorePasswordRef: "secret://java/store-password",
		Alias: "identity", Format: "pkcs12",
	}
	seen := map[string]bool{}
	for _, kind := range HostConnectorKinds() {
		if seen[kind] {
			t.Fatalf("host connector census repeats %q", kind)
		}
		seen[kind] = true
		if _, err := hostPreflightActions(kind, target); err != nil {
			t.Errorf("advertised host connector %q has no usable preflight plan: %v", kind, err)
		}
	}
	if _, err := hostPreflightActions("future-connector", target); err == nil {
		t.Fatal("an unknown host connector received a generic passing preflight")
	}
}
