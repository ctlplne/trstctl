// SPDX-License-Identifier: BUSL-1.1

package demo

import (
	"os/exec"
	"strings"
	"testing"
)

// Exercise the real shell decisions. The fake Docker CLI only accepts the
// project's own volume and the product's supported install-id command.
func TestRetainedDemoInstallation(t *testing.T) {
	const id = "tci-0000000000000000000000000000000f"
	const driver = `docker() {
case "$*" in
  "volume ls -q --filter label=com.docker.compose.project=demo-123 --filter label=com.docker.compose.volume=pgdata")
    [ "$SCENARIO" != error ] || exit 18
    [ "$SCENARIO" != fresh ] || exit 0
    echo demo-123_pgdata ;;
  "compose -p demo-123 up -d --wait --wait-timeout 90 postgres") [ "$SCENARIO" != unavailable ] ;;
  "image inspect --format {{.Id}} my-demo:local") [ "$SCENARIO" != missing ] ;;
  "compose -p demo-123 build trstctl") [ "$SCENARIO" = missing ] && echo "build progress" ;;
  "compose -p demo-123 run --rm -T --no-deps --pull never trstctl license install-id")
    [ "$SCENARIO" != fresh ] || exit 2
    [ "$SCENARIO" != failed ] || exit 1
    printf '%s\n' "$RESULT" ;;
  *) exit 90 ;;
esac
}
. ./resume-id.sh
`
	for _, tc := range []struct {
		scenario, value, want string
		ok                    bool
	}{
		{"fresh", id, "", true},
		{"retained", id, id, true},
		{"missing", id, id, true},
		{"error", id, "", false},
		{"unavailable", id, "", false},
		{"failed", id, "", false},
		{"empty", "", "", false},
		{"short", "tci-abcd", "", false},
		{"unexpected prefix", "abcd" + id[4:], "", false},
		{"nonhex", id[:35] + "z", "", false},
		{"extra output", id + "\n" + id, "", false},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "sh", "-c", driver, "resume-id.sh", "demo-123", "my-demo:local", "docker", "compose", "-p", "demo-123")
			cmd.Env = []string{"PATH=/nonexistent", "SCENARIO=" + tc.scenario, "RESULT=" + tc.value}
			out, err := cmd.Output()
			if (err == nil) != tc.ok || strings.TrimSuffix(string(out), "\n") != tc.want {
				t.Fatalf("installation readback produced %q, error %v", out, err)
			}
		})
	}
}

func TestRetainedDemoIDIsLimitedToEvaluationBuilds(t *testing.T) {
	file := read(t, "..", "docker", "Dockerfile")
	_, demo, found := strings.Cut(file, "FROM build AS demo-build")
	stage, _, end := strings.Cut(demo, "FROM runtime AS demo")
	if !found || !end || !strings.Contains(stage, "ARG DEMO_INSTALL_ID") || !strings.Contains(stage, `demo_install_id="${DEMO_INSTALL_ID`) || strings.Count(file, "DEMO_INSTALL_ID") != 2 {
		t.Fatal("only demo-build can select a retained installation ID")
	}
	launcher := read(t, "lab", "run.sh")
	if err := requireSourceOrder(launcher, []string{"lab_ports=", `if [ -z "${TRSTCTL_LAB_LICENSE_FILE:-}" ]`, "resume-id.sh", "$compose build trstctl demo-seed"}); err != nil {
		t.Fatal(err)
	}
}
