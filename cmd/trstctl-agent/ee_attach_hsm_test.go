// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// The official agent links the paid code for keys in an appliance's HSM and nothing else
// under ee/. The image for a hardware token adds that token's driver. The Core build links
// nothing under ee/, whatever other tag it has.
func TestTheAgentLinksOnlyThePaidCodeOfItsBuild(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	type build struct {
		tags string
		paid []string
	}
	cases := []build{{"trstctl_core", nil}, {"trstctl_core,trstctl_agent_hsm", nil}}
	// A copy without ee/ can make only the Core builds.
	if repotree.HasPaidCode(t) {
		cases = append(cases,
			build{"", []string{"appliancehsm/device"}},
			build{"trstctl_agent_hsm", []string{"agenthsm", "appliancehsm/device", "kms/pkcs11"}})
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
			if name, found := strings.CutPrefix(dependency, "trstctl.com/trstctl/ee/"); found {
				paid = append(paid, name)
			}
		}
		slices.Sort(paid)
		if !slices.Equal(paid, tc.paid) {
			t.Errorf("agent built with tags %q links %v under ee/, want %v", tc.tags, paid, tc.paid)
		}
	}
}
