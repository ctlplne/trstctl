// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// An agent that answers and will not install says why, and what repairs it, on the waiting site.
func TestRenewalWaitSaysWhyAnAnsweringAgentDoesNotInstall(t *testing.T) {
	now := time.Now()
	agent := func(roles []string, census string) store.Agent {
		return store.Agent{ID: "a", Name: "web1", Status: "active", Roles: roles, LastSeenAt: &now,
			Executors: []byte(census), ExecutorsReportedAt: &now}
	}
	const config = `{"cert_path":"/etc/nginx/tls/site.crt","key_path":"/etc/nginx/tls/site.key"}`
	for name, test := range map[string]struct {
		agent          store.Agent
		reason, repair string
	}{
		"ready":   {agent: agent([]string{"host"}, `{"host_roots":["/etc/nginx"]}`)},
		"no role": {agent: agent(nil, `{}`), reason: waitAgentNotGranted, repair: "Give it that role on the Agents page"},
		"profile cannot be loaded": {agent: agent([]string{"host"}, `{"host_profile_error":"open /etc/trstctl-agent/host.json: no such file or directory"}`),
			reason: waitProfileUnusable, repair: "open /etc/trstctl-agent/host.json: no such file or directory). Put a valid profile file"},
		"claiming not started": {agent: agent([]string{"host"}, `{"kinds":[{"kind":"endpoint.renew","missing_flags":["--relay-claim"]}]}`),
			reason: waitAgentNotStarted, repair: "Restart it with --relay-claim"},
		"claims paused": {agent: agent([]string{"host"}, `{"pending_report_error":"a report cannot be sent"}`),
			reason: waitClaimsPaused, repair: "a report cannot be sent"},
		"path not allowed": {agent: agent([]string{"host"}, `{"host_roots":["/srv/tls"]}`),
			reason: waitPathNotPermitted, repair: "add the folder to allowed_roots"},
	} {
		site := store.RenewingSite{IdentityID: "i", Name: "site", Connector: "nginx", TargetConfig: []byte(config), Agent: test.agent}
		wait, waits := (&API{}).renewalWaitFor(site, now)
		if waits != (test.reason != "") || wait.Reason != test.reason || !strings.Contains(wait.Detail, test.repair) {
			t.Errorf("%s: %v %+v", name, waits, wait)
		}
	}
	offline := agent([]string{"host"}, `{}`)
	past := now.Add(-time.Hour)
	offline.LastSeenAt = &past
	if wait, waits := (&API{}).renewalWaitFor(store.RenewingSite{Name: "site", Connector: "nginx", Agent: offline}, now); !waits || wait.Reason != waitAgentAbsent ||
		!strings.Contains(wait.Detail, "The certificate waits for agent web1") {
		t.Errorf("offline: %+v", wait)
	}
}
