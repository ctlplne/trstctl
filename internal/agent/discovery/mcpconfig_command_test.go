// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// C0250: a credential written inline in a one-string command line is neither
// reported nor left unflagged: only the program's name leaves the host and the
// entry is marked as holding a static credential.
func TestMCPCommandLineCredentialIsNotReportedC0250(t *testing.T) {
	const token = "sk-abcdefghijklmnopqrstuvwxyz0123"
	for _, command := range []string{
		"npx -y srv --api-key=" + token,
		"env API_TOKEN=" + token + " node server.js",
		"API_TOKEN=" + token + " node server.js",
		"srv --password hunter2hunter2",
	} {
		raw, _ := json.Marshal(command)
		f, ok := describeMCPServer("/c.json", "json", "srv", &mcpServerEntry{Command: raw})
		if !ok {
			t.Fatalf("%q: not a server", command)
		}
		if !f.StaticCredential || len(f.CredentialFields) == 0 {
			t.Errorf("%q: not flagged as a static credential: %+v", command, f)
		}
		for _, secretValue := range []string{token, "hunter2hunter2"} {
			if strings.Contains(f.Command, secretValue) || strings.Contains(strings.Join(f.CredentialFields, ","), secretValue) {
				t.Errorf("%q: the credential reached the report: %+v", command, f)
			}
		}
		if strings.ContainsAny(f.Command, " =") {
			t.Errorf("%q: command %q is not a bare program name", command, f.Command)
		}
	}
	// Plain commands are unchanged.
	raw, _ := json.Marshal("/usr/local/bin/npx")
	f, _ := describeMCPServer("/c.json", "json", "srv", &mcpServerEntry{Command: raw})
	if f.Command != "npx" || f.StaticCredential || !slices.Equal(f.CredentialFields, nil) {
		t.Errorf("plain command reported as %+v", f)
	}
}
