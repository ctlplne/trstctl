// SPDX-License-Identifier: BUSL-1.1

package secretsync

import "testing"

// N0107: classic targets hold a remote key to their receiver's grammar.
func TestN0107ClassicTargetKeyGrammar(t *testing.T) {
	k := &KubernetesPusher{}
	for _, ok := range []string{"db-password", "app.v1"} {
		if err := k.ValidKey(ok); err != nil {
			t.Errorf("kubernetes key %q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Upper", "a_b", "../x", "-a", "a/b"} {
		if err := k.ValidKey(bad); err == nil {
			t.Errorf("kubernetes key %q accepted", bad)
		}
	}
	a := &AWSSecretsManagerPusher{}
	if err := a.ValidKey("prod/db-password"); err != nil {
		t.Errorf("secret name refused: %v", err)
	}
	for _, bad := range []string{"", "arn:aws:secretsmanager:us-east-1:111122223333:secret:other-AbCdEf", "a b"} {
		if err := a.ValidKey(bad); err == nil {
			t.Errorf("aws key %q accepted", bad)
		}
	}
}
