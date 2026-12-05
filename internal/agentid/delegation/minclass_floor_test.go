// SPDX-License-Identifier: BUSL-1.1

package delegation

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadMinClassPolicyC0055(t *testing.T) {
	if policy, err := LoadMinClassPolicy(""); err != nil || policy != nil {
		t.Fatalf("no floor = (%v, %v)", policy, err)
	}
	dir := t.TempDir()
	if policy, err := LoadMinClassPolicy(dir); err != nil || policy != nil {
		t.Fatalf("missing file = (%v, %v), want no policy", policy, err)
	}
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, MinClassPolicyFile), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"prod-deploy":"hardware-tpm","read-only":"none"}`)
	policy, err := LoadMinClassPolicy(dir)
	if err != nil || len(policy) != 2 || policy.Min("prod-deploy") != ClassHardwareTPM || policy.Min("read-only") != ClassNone {
		t.Fatalf("policy = (%v, %v)", policy, err)
	}
	if _, named := policy["unlisted"]; named {
		t.Fatal("an unlisted class appears in the policy")
	}
	for name, body := range map[string]string{
		"unknown attestation class": `{"prod-deploy":"tpm"}`,
		"unnormalized class":        `{"Prod-Deploy":"hsm"}`,
		"not an object":             `["prod-deploy"]`,
		"trailing content":          `{"prod-deploy":"hsm"} {}`,
		"empty file":                ``,
	} {
		write(body)
		if policy, err := LoadMinClassPolicy(dir); err == nil {
			t.Errorf("%s: loaded %v, want an error", name, policy)
		}
	}
}
