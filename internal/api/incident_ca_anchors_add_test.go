// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os/exec"
	"strings"
	"testing"
)

// A host reports the path of the file that holds the compromised CA. The command
// that adds the new root there is run with sudo, so the path stays one word.
func TestAddByHandQuotesThePathThatAHostReported(t *testing.T) {
	const reported = "os/opt/app/ca.pem'; echo RUN-AS-ROOT; echo '#3"
	command := addByHand(trustFilePath(reported))
	harmless := strings.NewReplacer("sudo tee -a", "echo would-append-to", "cat new-root.pem", "true").Replace(command)
	out, err := exec.Command("/bin/sh", "-c", strings.TrimSuffix(harmless, " >/dev/null")).CombinedOutput() // #nosec G204 -- the test's own harmless command (CWE-78)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "\nRUN-AS-ROOT\n") {
		t.Errorf("the path that the host reported ran as a command of its own: %q", out)
	}
	for path, want := range map[string]string{
		"/opt/app/ca.pem":       "cat new-root.pem | sudo tee -a /opt/app/ca.pem >/dev/null",
		"/opt/my app/$(id).pem": "cat new-root.pem | sudo tee -a '/opt/my app/$(id).pem' >/dev/null",
		"-bundle.pem":           "cat new-root.pem | sudo tee -a -- -bundle.pem >/dev/null",
	} {
		if got := addByHand(path); got != want {
			t.Errorf("addByHand(%q) = %q, want %q", path, got, want)
		}
	}
	for _, path := range []string{"/opt/app/ca\n.pem", "/etc/pki/ca-trust/x\x1b.pem"} {
		if got := addByHand(path); strings.Contains(got, "sudo ") {
			t.Errorf("a path with control characters is offered as a command: %q", got)
		}
	}
}
