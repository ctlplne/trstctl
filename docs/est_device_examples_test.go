// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestESTConsoleCommandsMatchDeviceWalkthrough(t *testing.T) {
	guide := read(t, "journeys/enroll-devices.md")
	var commands map[string][]string
	if err := json.Unmarshal([]byte(read(t, "../web/src/pages/protocols/estClientSetup.json")), &commands); err != nil {
		t.Fatal(err)
	}
	for _, step := range []string{"fetch", "csr", "key", "issue", "verify", "prepareRenewal", "renew", "verifyRenewal"} {
		example := strings.Join(commands[step], "\n   ")
		if example == "" || !strings.Contains(guide, "   ```bash\n   "+example+"\n   ```") {
			t.Errorf("console %s command differs from the tested walkthrough", step)
		}
	}
}

// Both entry points are used independently. A working reference does not
// compensate for an unauthenticated copy in the device walkthrough.
func TestESTEnrollmentExamplesUseTheSameAuthenticatedRequest(t *testing.T) {
	var first string
	for _, path := range []string{"journeys/enroll-devices.md", "features/enrollment-protocols.md"} {
		t.Run(path, func(t *testing.T) {
			guide := read(t, path)
			if !strings.Contains(guide, "certs:issue") {
				t.Error("the device operator needs the issuance scope")
			}
			if strings.Contains(strings.Join(strings.Fields(guide), " "), "scoped bootstrap token") {
				t.Error("the main EST listener needs an issuance access key")
			}
			var found int
			for i, block := range strings.Split(guide, "```") {
				if i%2 == 0 || !strings.Contains(block, "curl") || !strings.Contains(block, "/simpleenroll") {
					continue
				}
				found++
				// Markdown list indentation differs between the two pages.
				lines := strings.Split(strings.TrimSpace(block), "\n")
				for j, line := range lines {
					lines[j] = strings.TrimSpace(line)
				}
				command := strings.Join(lines, "\n")
				for _, required := range []string{
					"Authorization: Bearer %s", "TRSTCTL_ISSUER_TOKEN", "--header @-",
					"application/pkcs10", "Idempotency-Key: ", "EST_REQUEST_ID",
					"--data-binary @request.b64", "--proto '=https'", "--fail", "--output issued.p7",
				} {
					if !strings.Contains(command, required) {
						t.Errorf("missing %q in the EST request", required)
					}
				}
				if strings.Contains(command, "uuidgen") || strings.Contains(command, "--insecure") {
					t.Error("retries need the same request ID and a verified TLS connection")
				}
				if first == "" {
					first = command
				} else if command != first {
					t.Error("the runnable EST enrollment examples diverge")
				}
			}
			if found != 1 {
				t.Errorf("found %d EST enrollment examples, want one", found)
			}
		})
	}
}
