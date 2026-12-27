// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"errors"
	"time"

	"trstctl.com/trstctl/internal/breakglass/offline"
	"trstctl.com/trstctl/internal/crypto"
)

// SignCRL signs the list of the recovery CA with the serials that a quorum of custodians
// approved. The number is the time of signing, so that a later list replaces an earlier one.
func (v *OfflineBreakglassVault) SignCRL(request offline.CRLRequest, approvals []offline.OfflineApproval) ([]byte, time.Time, error) {
	unlock, err := lockOfflineVault(v.store.dir)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer unlock()
	kit, err := v.LoadKit()
	if err != nil {
		return nil, time.Time{}, err
	}
	if request.CAKeySHA256 != crypto.SHA256Hex(kit.PublicKeyDER) {
		return nil, time.Time{}, errors.New("signing: offline list request was approved for another recovery CA")
	}
	now := time.Now().UTC()
	if err := offline.VerifyCRLApprovals(kit.Policy, request, approvals, now); err != nil {
		return nil, time.Time{}, err
	}
	held, err := v.store.LoadHandle(offlineBreakglassHandle)
	if err != nil {
		return nil, time.Time{}, err
	}
	if held == nil || !held.constraints.offlineOnly {
		return nil, time.Time{}, errors.New("signing: offline-only CA key unavailable")
	}
	defer held.signer.Destroy()
	if !bytes.Equal(held.signer.Public().DER, kit.PublicKeyDER) {
		return nil, time.Time{}, errors.New("signing: sealed recovery key differs from public kit")
	}
	entries := make([]crypto.RevokedSerial, len(request.Serials))
	for i, serial := range request.Serials {
		entries[i] = crypto.RevokedSerial{Serial: serial, RevokedAt: now}
	}
	nextUpdate := now.Add(time.Duration(request.ValiditySeconds) * time.Second)
	der, err := crypto.CreateCRL(kit.CACertDER, held.signer, entries, now.Unix(), now, nextUpdate)
	return der, nextUpdate, err
}
