// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An agent in a cluster needs both certificates before it can enroll, and the files are in a
// container without a shell.
func TestAgentTrustBundleHoldsWhatAnAgentMustTrust(t *testing.T) {
	certificate := func() []byte {
		listener := httptest.NewTLSServer(nil)
		t.Cleanup(listener.Close)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: listener.Certificate().Raw})
	}
	dir := t.TempDir()
	https, agentCA := filepath.Join(dir, "https.crt"), filepath.Join(dir, "agent-ca.crt")
	settings := map[string]string{
		"TRSTCTL_AGENT_CHANNEL_ENABLED":          "true",
		"TRSTCTL_AGENT_CHANNEL_CA_CERT_FILE":     agentCA,
		"TRSTCTL_SERVER_TLS_MODE":                "internal",
		"TRSTCTL_SERVER_TLS_INTERNAL_TRUST_FILE": https,
	}
	channel, built := certificate(), certificate()
	for path, content := range map[string][]byte{agentCA: channel, https: built} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bundle := func(args ...string) (out, notes string, err error) {
		var stdout, stderr bytes.Buffer
		err = run(t.Context(), append([]string{"agent-trust-bundle"}, args...), envFunc(settings), &stdout, &stderr)
		return stdout.String(), stderr.String(), err
	}
	if out, notes, err := bundle(); err != nil || out != string(channel)+string(built) || notes != "" {
		t.Fatalf("with the built-in certificate: %q, notes %q, %v; want both certificates", out, notes, err)
	}
	// With the operator's own certificate its CA is theirs, and the command says that it is missing.
	settings["TRSTCTL_SERVER_TLS_MODE"] = "file"
	settings["TRSTCTL_SERVER_TLS_CERT_FILE"], settings["TRSTCTL_SERVER_TLS_KEY_FILE"] = https, filepath.Join(dir, "unused.key")
	if out, notes, err := bundle(); err != nil || out != string(channel) || !strings.Contains(notes, https) {
		t.Fatalf("with the operator's certificate: %q, notes %q, %v", out, notes, err)
	}
	if _, _, err := bundle("extra"); err == nil {
		t.Fatal("an argument that means nothing was accepted")
	}
	if err := os.WriteFile(agentCA, append(bytes.Clone(channel), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("fixture")})...), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, _, err := bundle(); err == nil || out != "" {
		t.Fatal("a file that also holds a key was printed")
	}
	settings["TRSTCTL_AGENT_CHANNEL_ENABLED"] = "false"
	if _, _, err := bundle(); err == nil || !strings.Contains(err.Error(), "agent channel is off") || !strings.Contains(err.Error(), "this shell's environment") || !strings.Contains(err.Error(), "TRSTCTL_CONFIG_FILE") {
		t.Fatalf("without the agent channel: %v", err)
	}
}
