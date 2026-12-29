// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"strings"
	"testing"
)

// A child signer runs as the control plane's account, so an approval authority
// beside it guards nothing.
func TestAnAuthorityBesideAChildSignerIsAnEvaluationSetting(t *testing.T) {
	const name = "signer.authority with signer.mode=child"
	cfg := Default()
	if found := strings.Join(cfg.EvaluationSettings(), "\n"); strings.Contains(found, name) {
		t.Fatalf("no authority is set up:\n%s", found)
	}
	cfg.Signer.Authority.Addresses = []string{"authority.internal:9450"}
	if found := strings.Join(cfg.EvaluationSettings(), "\n"); !strings.Contains(found, name) {
		t.Fatalf("not named:\n%s", found)
	}
	cfg.Signer.Mode = SignerExternal
	if found := strings.Join(cfg.EvaluationSettings(), "\n"); strings.Contains(found, name) {
		t.Fatalf("named for an external signer:\n%s", found)
	}
}
