// SPDX-License-Identifier: BUSL-1.1

package cli

import "testing"

// C0433: under --confine-network the command is not told where host-side
// sockets live; without it the environment passes through as before.
func TestC0433ConfinedAgentDropsHostSocketVariables(t *testing.T) {
	drop := agentEnvFilter(true)
	for _, name := range []string{"SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "DOCKER_HOST", "XDG_RUNTIME_DIR", "TRSTCTL_TOKEN"} {
		if !drop(name) {
			t.Errorf("%s survived the confined environment filter", name)
		}
	}
	open := agentEnvFilter(false)
	if open("SSH_AUTH_SOCK") || !open("TRSTCTL_ADMIN_TOKEN") || drop("PATH") {
		t.Error("unconfined filter must keep SSH_AUTH_SOCK and still drop tokens; PATH must always pass")
	}
}
