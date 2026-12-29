// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"

	"trstctl.com/trstctl/internal/orchestrator"
)

type renewalSlotKey struct{}

// renewalSlot names the certificate that an admitted enrollment renews and the
// request that renews it.
type renewalSlot struct{ certificate, request string }

func withRenewalSlot(ctx context.Context, certificate, request string) context.Context {
	return context.WithValue(ctx, renewalSlotKey{}, renewalSlot{certificate: certificate, request: request})
}

var errRenewalNotSigned = errors.New("server: the renewal was not signed")

// inRenewalSlot signs inside one of the few renewals that a certificate has, so
// that only a signed renewal uses one up. Any failure frees it, also one whose
// effect is unknown: the device asks again with a new request, and a CA that was
// away must not end a certificate's renewals. A claim that a stopped process
// left behind is taken over once it is stale.
func inRenewalSlot(ctx context.Context, idem *orchestrator.Idempotency, tenantID string,
	sign func(context.Context) ([]byte, error),
) ([]byte, error) {
	slot, renewing := ctx.Value(renewalSlotKey{}).(renewalSlot)
	if !renewing || idem == nil {
		return sign(ctx)
	}
	var failure error
	out, err := idem.DoSuccessor(ctx, tenantID, slot.certificate, slot.request, func(ctx context.Context) ([]byte, error) {
		signed, err := sign(ctx)
		if err != nil {
			failure = err
			return nil, errRenewalNotSigned
		}
		return signed, nil
	})
	if failure != nil {
		return nil, failure
	}
	return out, err
}
