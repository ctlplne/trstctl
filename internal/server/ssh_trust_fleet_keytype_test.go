// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// TestN0263SSHTrustFleetRefusesAMismatchedKeyTypeToken: the Go parser skips the
// leading key-type token but OpenSSH rejects a line whose token disagrees with
// the key, so a rollout must not accept it.
func TestN0263SSHTrustFleetRefusesAMismatchedKeyTypeToken(t *testing.T) {
	const blob = "AAAAC3NzaC1lZDI1NTE5AAAAIEONBEKOQaw/bt2mEQDmf9AQ68I5RY375vL/1Fe94Slh"
	if err := requireCAKeyTypeMatchesBlob([]byte("ssh-ed25519 " + blob + "\n")); err != nil {
		t.Fatalf("a genuine line: %v", err)
	}
	for _, line := range []string{"ssh-rsa " + blob + "\n", "anything " + blob + "\n"} {
		if err := requireCAKeyTypeMatchesBlob([]byte(line)); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}
