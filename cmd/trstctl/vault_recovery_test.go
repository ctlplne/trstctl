// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVaultRecoveryCommandRunsOffline(t *testing.T) {
	noConfig := func(string) string {
		t.Fatal("offline preparation must not load server or token configuration")
		return ""
	}
	var stdout, stderr bytes.Buffer
	if err := run(t.Context(), []string{"vault-recovery", "--help"}, noConfig, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "-refusal") {
		t.Fatal("missing refusal option")
	}
	for _, field := range []string{"audit-log", "directory", "reference", "mount", "role", "accessor-hmac", "serial"} {
		if !strings.Contains(stderr.String(), "-"+field+" ") {
			t.Errorf("missing flag %s", field)
		}
	}
	for _, args := range [][]string{{}, {"--audit-log", "example", "unexpected"}, {"--audit-log", "example", "--reference", "../bad", "--accessor-hmac", "do-not-repeat"}} {
		stderr.Reset()
		err := run(t.Context(), append([]string{"vault-recovery"}, args...), noConfig, &stdout, &stderr)
		if err == nil || stdout.Len() != 0 || strings.Contains(stderr.String()+err.Error(), "do-not-repeat") {
			t.Fatal("invalid request was accepted or the supplied value was exposed")
		}
	}
}
