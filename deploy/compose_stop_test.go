// SPDX-License-Identifier: BUSL-1.1

package deploy_test

import (
	"os"
	"strings"
	"testing"
)

// A clean stop ends the control plane before its databases, and waits for it
// longer than the control plane takes to deliver what is queued.
func TestComposeStopsTheControlPlaneCleanly(t *testing.T) {
	raw, err := os.ReadFile("docker/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, service, found := strings.Cut(string(raw), "\n  trstctl:\n")
	if !found {
		t.Fatal("docker-compose.yml has no trstctl service")
	}
	service, _, _ = strings.Cut(service, "\n    environment:")
	for _, want := range []string{"stop_grace_period: 45s", "depends_on:", "postgres:"} {
		if !strings.Contains(service, want) {
			t.Errorf("the trstctl service lacks %q", want)
		}
	}
}
