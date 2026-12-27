// SPDX-License-Identifier: BUSL-1.1

package auditanchor

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/tsa"
)

type absentTimestamper struct{}

func (absentTimestamper) Timestamp(context.Context, []byte) (tsa.Token, error) {
	return tsa.Token{}, fmt.Errorf("not served: %w", ErrNoTimestamper)
}

// Where no timestamp authority is configured the export says that, not that one did not answer.
func TestAnchorSaysThatNoAuthorityIsConfigured(t *testing.T) {
	anchor, err := AnchorHead(context.Background(), absentTimestamper{}, "head")
	if !errors.Is(err, ErrNoTimestamper) || !strings.Contains(anchor.Detail, "no timestamp authority is configured") {
		t.Fatalf("anchor = %q, %v", anchor.Detail, err)
	}
}
