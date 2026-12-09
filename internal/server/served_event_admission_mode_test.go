// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
)

func TestServedHarnessUsesProductionAppendMode(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	// Sequence zero cannot refer to a stored envelope. A production source
	// refuses the history operation before even looking up the sequence.
	if err := h.log.Delete(t.Context(), 0); !errors.Is(err, events.ErrLegacyHistoryMutationUnavailable) {
		t.Fatalf("served source allowed legacy history access: got %v, want the production refusal", err)
	}
}
