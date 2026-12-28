// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// Only the agent image with a hardware token links paid code. Every other
// agent, the Core build included, links nothing under ee/ and no HSM driver.
func TestOnlyTheTokenImageAgentLinksPaidCode(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tags string
		paid bool
	}{{"", false}, {"trstctl_core", false}, {"trstctl_core,trstctl_agent_hsm", false}}
	// The token image is the one build that a copy without ee/ cannot make.
	if repotree.HasPaidCode(t) {
		cases = append(cases, struct {
			tags string
			paid bool
		}{"trstctl_agent_hsm", true})
	}
	for _, tc := range cases {
		command := exec.Command("go", "list", "-deps", "-tags", tc.tags, "./cmd/trstctl-agent") // #nosec G204 -- fixed local go tool listing this repository (CWE-78)
		command.Dir = repo
		command.Env = append(os.Environ(), "CGO_ENABLED=1")
		output, err := command.Output()
		if err != nil {
			t.Fatalf("go list -tags %q: %v", tc.tags, err)
		}
		var paid []string
		for _, dependency := range strings.Fields(string(output)) {
			if strings.HasPrefix(dependency, "trstctl.com/trstctl/ee/") {
				paid = append(paid, dependency)
			}
		}
		if got := len(paid) > 0; got != tc.paid {
			t.Errorf("agent built with tags %q links %v", tc.tags, paid)
		}
	}
}
