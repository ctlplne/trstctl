// SPDX-License-Identifier: LicenseRef-trstctl-EE

package auditcompliance_test

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const a202LocalStackImage = "localstack/localstack@sha256:b279c01f4cfb8f985a482e4014cabc1e2697b9d7a6c8c8db2e40f4d9f93687c7"

// a201Container runs one image on a loopback port for the test and returns
// its container id and host address.
func a201Container(t *testing.T, port string, args ...string) (string, string) {
	t.Helper()
	// Not --rm: a container that exits at once is kept until cleanup, so the
	// failure below can say why (CI on 491: LocalStack exited on the runner
	// before its port was published, and nothing recorded the reason).
	run := append([]string{"run", "-d", "-p", "127.0.0.1::" + port}, args...)
	// The container's ID is on stdout alone: when the runner first pulls the
	// image, stderr carries the pull's progress (CI on 501: that progress was
	// taken for the ID, and "docker port" found no such object).
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("docker", run...) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("docker run: %v\n%s%s", err, stdout.Bytes(), stderr.Bytes())
	}
	lines := strings.Fields(stdout.String())
	if len(lines) == 0 {
		t.Fatalf("docker run printed no container ID\n%s", stderr.Bytes())
	}
	id := lines[len(lines)-1]
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", id).Run() }) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	mapped, err := exec.Command("docker", "port", id, port+"/tcp").Output()      // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	if err != nil {
		state, _ := exec.Command("docker", "inspect", "--format", "{{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} error={{.State.Error}}", id).CombinedOutput() // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		logs, _ := exec.Command("docker", "logs", "--tail", "60", id).CombinedOutput()                                                                                               // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
		t.Fatalf("docker port: %v (container %s)\n%s", err, strings.TrimSpace(string(state)), logs)
	}
	return id, strings.TrimSpace(strings.Split(string(mapped), "\n")[0])
}

// a201Exec runs a command inside a container and returns its output.
func a201Exec(id string, args ...string) (string, error) {
	out, err := exec.Command("docker", append([]string{"exec", id}, args...)...).CombinedOutput() // #nosec G204 G702 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	return strings.TrimSpace(string(out)), err
}

func a201Await(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not become ready", what)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
