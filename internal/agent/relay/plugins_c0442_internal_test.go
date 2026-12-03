// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/plugincensus"
	"trstctl.com/trstctl/internal/pluginhost"
)

// C0442: a validly signed manifest that the census refuses (33 actions here,
// a description with a control character, a header token outside the census
// charset) made Census panic on the first heartbeat. It now reports the module
// as incompatible and keeps the rest.
func TestC0442CensusDoesNotPanicOnAManifestTheCensusRefuses(t *testing.T) {
	hex := "sha256:" + strings.Repeat("a", 64)
	pub := "sha256:" + strings.Repeat("b", 64)
	build := func(mutate func(*ModuleStatus)) ModuleStatus {
		st := ModuleStatus{State: ModuleLoaded}
		st.Manifest.Version = "1.2.3"
		st.Manifest.HostAPI.Min, st.Manifest.HostAPI.Max = 1, 1
		st.Manifest.Idempotency, st.Manifest.Revocation = "create-new", "none"
		st.Manifest.Actions = []string{"deploy"}
		mutate(&st)
		return st
	}
	cases := map[string]ModuleStatus{
		"good": build(func(*ModuleStatus) {}),
		"many-actions": build(func(st *ModuleStatus) {
			st.Manifest.Actions = make([]string, 33)
			for i := range st.Manifest.Actions {
				st.Manifest.Actions[i] = "deploy"
			}
		}),
		"duplicate-input": build(func(st *ModuleStatus) {
			st.Manifest.Inputs = []pluginhost.ManifestInput{{Name: "token", Type: "string"}, {Name: "token", Type: "string"}}
		}),
		"long-reason": build(func(st *ModuleStatus) { st.State = ModuleAwaitingApproval; st.Reason = strings.Repeat("x", 600) }),
	}
	r := &PluginRuntime{modules: map[string]*pluginModule{}, status: map[string]ModuleStatus{}, census: map[string]plugincensus.Entry{}}
	for name, st := range cases {
		r.status[name] = st
		r.census[name] = plugincensus.Entry{Name: name, Digest: hex, Publisher: pub, ExecutionContext: plugincensus.ExecutionContextNetworkRelayWASM, Grants: []plugincensus.Grant{}}
	}
	got := r.Census()
	if len(got) != len(cases) {
		t.Fatalf("census has %d entries, want %d: %+v", len(got), len(cases), got)
	}
	for _, entry := range got {
		switch entry.Name {
		case "good":
			if entry.Module == nil || entry.Module.State != plugincensus.ModuleStateLoaded {
				t.Fatalf("a well-formed module was degraded: %+v", entry.Module)
			}
		default:
			if entry.Module == nil || entry.Module.State != plugincensus.ModuleStateIncompatible || entry.Module.StateReason == "" {
				t.Fatalf("%s: out-of-limits module = %+v, want incompatible with a reason", entry.Name, entry.Module)
			}
		}
	}
}
