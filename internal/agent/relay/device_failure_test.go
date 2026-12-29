// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/connector"
)

func TestDeviceFailureDoesNotEchoDeviceOutput(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{connector.ErrSignInRefused, "credentials"},
		{context.DeadlineExceeded, "deadline"},
		{context.Canceled, "canceled"},
		{errors.New("device text"), "device"},
	} {
		err := fmt.Errorf("sample-marker\nsecond line: %w", tc.cause)
		got := deviceFailureReason(err)
		if strings.ContainsAny(got, "\r\n") || strings.Contains(got, "sample-marker") || strings.Contains(got, "device text") || !strings.Contains(got, tc.want) {
			t.Fatalf("unsafe or unhelpful diagnostic %q", got)
		}
	}
}
