// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/secretscan"
)

func TestSecretScanVersionMismatchIsUnavailableWithSafeOperatorGuidance(t *testing.T) {
	err := secretScanRequestError(fmt.Errorf("private-diagnostic-canary: %w", secretscan.ErrGitleaksVersionMismatch))
	var problem *apiError
	if !errors.As(err, &problem) || problem.status != http.StatusServiceUnavailable {
		t.Fatalf("scanner version mismatch = %v, want typed 503", err)
	}
	for _, want := range []string{secretscan.GitleaksPinnedVersion, "checksum-verified", "tools/gitleaks/install.sh"} {
		if !strings.Contains(problem.detail, want) {
			t.Errorf("operator instruction misses %q", want)
		}
	}
	if strings.Contains(problem.detail, "private-diagnostic-canary") {
		t.Fatal("private scanner output reached the API problem")
	}
}
