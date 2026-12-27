// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

// Without --force the command names what nobody would renew, and changes nothing.
func TestAgentsOffboardNamesTheSitesBeforeItActs(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	var cap capture
	srv := mockServer(t, 200, `{"agents":[{"id":"`+id+`","name":"web1","sites_served":{"count":1,"names":["web1.example.test"]}}]}`, &cap)
	env := cli.Env{Server: srv.URL, Token: "tok", Tenant: "tenant-1", HTTPClient: srv.Client()}
	code, _, stderr := run(t, []string{"agents", "offboard", id, "-f", "-"}, env, `{}`)
	if code != 2 || !strings.Contains(stderr, "web1.example.test") || !strings.Contains(stderr, "--force") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
	if cap.Method != "GET" || cap.Path != "/api/v1/agents" {
		t.Fatalf("request = %s %s", cap.Method, cap.Path)
	}
}

// A token that may not read identities gets no names, and is told why instead of
// being given a count of "more" after none.
func TestAgentsOffboardSaysWhyItCannotNameTheSites(t *testing.T) {
	id := "11111111-1111-1111-1111-111111111111"
	var cap capture
	srv := mockServer(t, 200, `{"agents":[{"id":"`+id+`","name":"db1","sites_served":{"count":1}}]}`, &cap)
	env := cli.Env{Server: srv.URL, Token: "tok", Tenant: "tenant-1", HTTPClient: srv.Client()}
	code, _, stderr := run(t, []string{"agents", "offboard", id, "-f", "-"}, env, `{}`)
	if code != 2 || !strings.Contains(stderr, "identities:read") || strings.Contains(stderr, "more") {
		t.Fatalf("code %d stderr %q", code, stderr)
	}
}
