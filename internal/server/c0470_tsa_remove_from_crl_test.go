// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
)

// C0470: the server's revocation recorder refuses removeFromCRL itself, so no
// caller can append the event.
func TestC0470ServerRefusesRemoveFromCRLTSARevocation(t *testing.T) {
	err := (&Server{}).revokeTSACertificateSerial(context.Background(), "t", "0a1b", crypto.RevocationReasonRemoveFromCRL)
	if !errors.Is(err, api.ErrInvalidTSARequest) {
		t.Fatalf("err = %v; want ErrInvalidTSARequest", err)
	}
}
