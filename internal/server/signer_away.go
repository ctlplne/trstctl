// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// errSignerAway answers a call that found no signer process to ask, usually because its
// supervisor is starting it again. It carries crypto.ErrSignerUnavailable, so a request is
// told to try again and queued work waits for the signer; without the type both took it
// for a failure of their own.
var errSignerAway = fmt.Errorf("server: the signer is not running: %w", crypto.ErrSignerUnavailable)

// signerAnswers asks the signer whether it serves before a certificate is signed, for at
// most two seconds.
func (s *Server) signerAnswers(ctx context.Context) error {
	client := s.signer.Client()
	if client == nil {
		return errSignerAway
	}
	hctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if !client.Healthy(hctx) {
		return fmt.Errorf("server: the signer did not answer (fail closed): %w", crypto.ErrSignerUnavailable)
	}
	return nil
}

// errSignTimeout is a signature the signer did not return within the signing limit.
var errSignTimeout = fmt.Errorf("server: signer timed out (fail closed): %w", crypto.ErrSignerUnavailable)
