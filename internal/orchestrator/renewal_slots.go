// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"fmt"
)

// MaxSuccessorsPerCertificate is how many certificates one certificate may
// renew into. A device that lost the answer and made a new key needs a second
// one; a copied key must not mint without end.
const MaxSuccessorsPerCertificate = 5

// ErrRenewalLimit means that a certificate has used all of its renewals.
var ErrRenewalLimit = fmt.Errorf("this certificate has been renewed %d times already; renew with the newest certificate, or enroll the device again", MaxSuccessorsPerCertificate)

// DoSuccessor runs one renewal of the certificate that slot names. The same
// request, told apart by binding, gets the same answer again. A different one
// takes the next of the certificate's few renewals.
func (i *Idempotency) DoSuccessor(ctx context.Context, tenantID, slot, binding string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
	key := slot
	for next := 1; next <= MaxSuccessorsPerCertificate; next++ {
		out, err := i.DoBound(ctx, tenantID, key, binding, fn)
		if !errors.Is(err, ErrIdempotencyConflict) {
			return out, err
		}
		key = fmt.Sprintf("%s#%d", slot, next)
	}
	return nil, ErrRenewalLimit
}
