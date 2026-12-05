// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"errors"
	"fmt"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// SuccessorKeyBinder publishes a key the signer already holds under a second,
// per-epoch handle. A PCAS successor generated before its approval is verified
// lives under a preparation handle; only the approved succession binds it to
// the epoch's own handle, so an unapproved request never occupies that handle
// (N0273).
type SuccessorKeyBinder interface {
	BindSuccessorKey(from, to string) (crypto.Signer, error)
}

// ErrSuccessorHandleTaken means the epoch handle already holds a different key:
// another succession of that epoch has completed.
var ErrSuccessorHandleTaken = errors.New("signing: the epoch successor handle holds a different key")

// BindSuccessorKey publishes the key held at from under to as a custody-only
// key and returns a view of it. It is idempotent: when to already holds the
// same key it returns that key. A different key at to is refused with
// ErrSuccessorHandleTaken. With a sealed key store the bound key is a separate
// copy reloaded from from's sealed file, so destroying one handle later never
// zeroizes the other; without one (evaluation) both handles share the key.
func (s *Server) BindSuccessorKey(from, to string) (crypto.Signer, error) {
	if from == "" || to == "" || from == to {
		return nil, errors.New("signing: successor bind needs two distinct handles")
	}
	if reservedAttestationHandle(from) || reservedAttestationHandle(to) {
		return nil, errReservedAttestationHandle
	}
	source, err := s.lookupSigningInside(&signerpb.KeyHandle{Id: from})
	if err != nil {
		return nil, fmt.Errorf("signing: successor bind source: %w", err)
	}
	if view, done, err := s.boundSuccessor(to, source); done {
		return view, err
	}
	held := &heldKey{signer: source.signer, constraints: keyConstraints{custodyOnly: true}}
	if s.store != nil {
		copied, err := s.store.LoadHandle(from)
		if err != nil {
			return nil, fmt.Errorf("signing: successor bind reload: %w", err)
		}
		if copied == nil {
			return nil, status.Error(codes.NotFound, "signing: successor bind source is not sealed")
		}
		held = &heldKey{signer: copied.signer, constraints: keyConstraints{custodyOnly: true}}
	}
	if err := s.mintHeldKey(to, held); err != nil {
		if s.store != nil {
			held.signer.Destroy()
		}
		if errors.Is(err, errKeyHandleExists) {
			if view, done, err := s.boundSuccessor(to, source); done {
				return view, err
			}
		}
		return nil, fmt.Errorf("signing: persist bound successor key: %w", err)
	}
	return crypto.SignerFromDigestSigner(s.revocationCheckedView(to, held.signer)), nil
}

// boundSuccessor reports whether to already holds a key, and if so whether it
// is source's key.
func (s *Server) boundSuccessor(to string, source *heldKey) (crypto.Signer, bool, error) {
	existing, err := s.lookupSigningInside(&signerpb.KeyHandle{Id: to})
	if status.Code(err) == codes.NotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	if existing.signer.Algorithm() != source.signer.Algorithm() ||
		!bytes.Equal(existing.signer.Public().DER, source.signer.Public().DER) {
		return nil, true, ErrSuccessorHandleTaken
	}
	return crypto.SignerFromDigestSigner(s.revocationCheckedView(to, existing.signer)), true, nil
}
