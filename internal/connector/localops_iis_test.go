// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestIISLocalErrorReportsOnlyKnownPhases(t *testing.T) {
	for _, tc := range []struct{ output, phase string }{
		{"", "startup"},
		{"trstctl-iis:input\r\ntrstctl-iis:module\r\n", "module"},
		{"trstctl-iis:staging\nprivate-value\n", "staging"},
		{"trstctl-iis:staging\ntrstctl-iis:encoding\r\nprivate-value\n", "encoding"},
		{"trstctl-iis:encoding-private-value\n", "startup"},
		{"trstctl-iis:import\ntrstctl-iis:cleanup-private-value\n", "import"},
		{"trstctl-iis:module\ntrstctl-iis:import\ntrstctl-iis:cleanup\n", "cleanup"},
		{"failure trstctl-iis:module\nprivate-value", "startup"},
	} {
		for _, cause := range []error{context.DeadlineExceeded, errors.New("process failure")} {
			err := iisImportFailure(cause, []byte(tc.output))
			if !errors.Is(err, cause) || !strings.Contains(err.Error(), "IIS import phase "+tc.phase+")") || strings.Contains(err.Error(), "private-value") {
				t.Errorf("phase %q: %v", tc.phase, err)
			}
		}
	}
}
