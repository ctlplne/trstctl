// SPDX-License-Identifier: BUSL-1.1

package server

import "testing"

// TestC0071RegisteredPAMSSHTargetHonorsUserPrincipalAllowlist proves a
// tenant-registered PAM SSH target cannot name a login the deployment's
// protocols.ssh_user_principals list does not certify.
func TestC0071RegisteredPAMSSHTargetHonorsUserPrincipalAllowlist(t *testing.T) {
	listed := &sshProtocol{userPrincipals: []string{"deploy"}}
	if err := requireRegisteredSSHPrincipals(listed, []string{"deploy"}); err != nil {
		t.Fatalf("a listed login was refused: %v", err)
	}
	if err := requireRegisteredSSHPrincipals(listed, []string{"deploy", "root"}); err == nil {
		t.Fatal("an unlisted login (root) was accepted")
	}
	if err := requireRegisteredSSHPrincipals(&sshProtocol{}, []string{"deploy"}); err == nil {
		t.Fatal("a target was accepted while no login names are listed")
	}
}
