// SPDX-License-Identifier: BUSL-1.1

package reconcile

import (
	"path/filepath"
	"strings"
	"testing"
)

// N0132: allow_insecure_loopback permits plain http only to a loopback host. With the
// flag set, a source for any other host still refuses to build, so no Vault or cloud
// bearer token is sent in cleartext to it.
func TestSourcesRefusePlainHTTPToNonLoopbackEvenWithTheFlag(t *testing.T) {
	token := filepath.Join(t.TempDir(), "token")
	access, secret := a168CredentialFiles(t, a168SecretKey)
	remote := "http://vault.example.com"
	if _, err := newVaultSource(VaultSourceConfig{AuthorityID: "a", Address: remote, TokenFile: token, KVMounts: []string{"secret"}, AllowInsecureLoopback: true}); err == nil || !strings.Contains(err.Error(), "loopback host") {
		t.Errorf("vault: plain http to a remote host = %v", err)
	}
	if _, err := newAWSKMSSource(AWSKMSSourceConfig{AuthorityID: "a", Region: "us-east-1", Address: remote, AccessKeyIDFile: access, SecretAccessKeyFile: secret, AllowInsecureLoopback: true}); err == nil || !strings.Contains(err.Error(), "loopback host") {
		t.Errorf("awskms: plain http to a remote host = %v", err)
	}
	if _, err := newGCPKMSSource(GCPKMSSourceConfig{AuthorityID: "a", KeyRing: "projects/p/locations/l/keyRings/r", Address: remote, TokenFile: token, AllowInsecureLoopback: true}); err == nil || !strings.Contains(err.Error(), "loopback host") {
		t.Errorf("gcpkms: plain http to a remote host = %v", err)
	}
	if _, err := newAzureKVKeySource(AzureKVKeySourceConfig{AuthorityID: "a", VaultURL: remote, TokenFile: token, AllowInsecureLoopback: true}); err == nil || !strings.Contains(err.Error(), "loopback host") {
		t.Errorf("azurekv: plain http to a remote host = %v", err)
	}
	if _, err := newVaultSource(VaultSourceConfig{AuthorityID: "a", Address: "http://127.0.0.1:8200", TokenFile: token, KVMounts: []string{"secret"}, AllowInsecureLoopback: true}); err != nil {
		t.Errorf("vault: plain http to loopback was refused: %v", err)
	}
}
