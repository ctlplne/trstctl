// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"maps"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestNoIDPOverlayLeavesTenantRegistrationToFirstRun(t *testing.T) {
	env := make(map[string]any)
	for _, file := range []string{"docker-compose.yml", "docker-compose.no-idp.yml"} {
		var cf composeFile
		if err := yaml.Unmarshal([]byte(readArtifact(t, file)), &cf); err != nil {
			t.Fatal(err)
		}
		maps.Copy(env, cf.Services["trstctl"].Environment)
	}
	if env["TRSTCTL_AUTH_OIDC_ENABLED"] != "false" {
		t.Fatal("the Compose first-administrator flow requires the bundled OIDC login to be off")
	}
	if env["TRSTCTL_SETUP_PRINT_LINK"] != "never" {
		t.Fatal("the one-time administrator link must be available through setup-link without appearing in Compose logs")
	}
	if profile := asEnvString(env["TRSTCTL_PROTOCOLS_PROFILE"]); profile != "" {
		t.Fatalf("protocol profile %q registers the SSO tenant before the new administrator can claim the installation", profile)
	}
}

func TestSetupLinkNamesThePublishedConsolePort(t *testing.T) {
	var cf composeFile
	if err := yaml.Unmarshal([]byte(readArtifact(t, "docker-compose.yml")), &cf); err != nil {
		t.Fatal(err)
	}
	env := cf.Services["trstctl"].Environment
	if got, want := asEnvString(env["TRSTCTL_SERVER_PUBLISHED_PORT"]), "${TRSTCTL_CONSOLE_PORT:-8443}"; got != want {
		t.Fatalf("server.published_port = %q, want %q so that the setup link carries the console port the stack publishes", got, want)
	}
	// server.public_origin would refuse everybody who opens the console by another name than localhost.
	if origin, set := env["TRSTCTL_SERVER_PUBLIC_ORIGIN"]; set {
		t.Fatalf("the evaluation limits the console to the origin %v", origin)
	}
}
