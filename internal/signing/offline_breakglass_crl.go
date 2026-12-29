// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/breakglass/offline"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/seal"
)

// offlineListRecord is one list that the vault signed, sealed in its journal.
type offlineListRecord struct {
	RequestHash string    `json:"request_hash"`
	DER         []byte    `json:"der"`
	NextUpdate  time.Time `json:"next_update"`
	SignedAt    time.Time `json:"signed_at"`
	Serials     []string  `json:"serials"`
}

// newestList names the record of the list that the vault signed last.
const newestList = "newest"

// SignCRL signs the list of the recovery CA with the serials that a quorum of custodians
// approved. The number is the time of signing, so that a later list replaces an earlier one.
// An approved request is signed once: asking again gives the first list, and a request that
// was prepared before the newest list is refused, because that list may name a serial that
// this request does not. dropped are the serials of the newest list that the new one lacks.
func (v *OfflineBreakglassVault) SignCRL(request offline.CRLRequest, approvals []offline.OfflineApproval) (der []byte, nextUpdate time.Time, dropped []string, err error) {
	unlock, err := lockOfflineVault(v.store.dir)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	defer unlock()
	kit, err := v.LoadKit()
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if request.CAKeySHA256 != crypto.SHA256Hex(kit.PublicKeyDER) {
		return nil, time.Time{}, nil, errors.New("signing: offline list request was approved for another recovery CA")
	}
	now := time.Now().UTC()
	if err := offline.VerifyCRLApprovals(kit.Policy, request, approvals, now); err != nil {
		return nil, time.Time{}, nil, err
	}
	message, err := request.CanonicalBytes()
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	digest := crypto.SHA256Hex(message)
	prior, found, err := v.readOfflineList(request.ID)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if found {
		if prior.RequestHash != digest {
			return nil, time.Time{}, nil, errors.New("signing: offline list ID already binds another request")
		}
		return prior.DER, prior.NextUpdate, nil, nil
	}
	newest, found, err := v.readOfflineList(newestList)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if found {
		if !request.PreparedAt.After(newest.SignedAt) {
			return nil, time.Time{}, nil, errors.New("signing: this list request was prepared before the newest list was signed; prepare it again with every serial to revoke, and have it approved")
		}
		for _, serial := range newest.Serials {
			if !slices.Contains(request.Serials, serial) {
				dropped = append(dropped, serial)
			}
		}
	}
	held, err := v.store.LoadHandle(offlineBreakglassHandle)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	if held == nil || !held.constraints.offlineOnly {
		return nil, time.Time{}, nil, errors.New("signing: offline-only CA key unavailable")
	}
	defer held.signer.Destroy()
	if !bytes.Equal(held.signer.Public().DER, kit.PublicKeyDER) {
		return nil, time.Time{}, nil, errors.New("signing: sealed recovery key differs from public kit")
	}
	entries := make([]crypto.RevokedSerial, len(request.Serials))
	for i, serial := range request.Serials {
		entries[i] = crypto.RevokedSerial{Serial: serial, RevokedAt: now}
	}
	nextUpdate = now.Add(time.Duration(request.ValiditySeconds) * time.Second)
	der, err = crypto.CreateCRL(kit.CACertDER, held.signer, entries, now.Unix(), now, nextUpdate)
	if err != nil {
		return nil, time.Time{}, nil, err
	}
	record := offlineListRecord{RequestHash: digest, DER: der, NextUpdate: nextUpdate, SignedAt: now, Serials: request.Serials}
	// The newest list first: a crash between the two writes then refuses this
	// request, which is prepared again, and never signs it a second time.
	for _, name := range []string{newestList, request.ID} {
		if err := v.writeOfflineList(name, record); err != nil {
			return nil, time.Time{}, nil, err
		}
	}
	return der, nextUpdate, dropped, nil
}

func (v *OfflineBreakglassVault) offlineListPath(name string) string {
	return filepath.Join(v.store.dir, "offline-lists", crypto.SHA256Hex([]byte(name))+".sealed")
}

func offlineListContext(name string) []byte {
	return []byte("trstctl:offline-breakglass-list:v1\x00" + name)
}

func (v *OfflineBreakglassVault) readOfflineList(name string) (offlineListRecord, bool, error) {
	sealed, err := os.ReadFile(v.offlineListPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return offlineListRecord{}, false, nil
	}
	if err != nil {
		return offlineListRecord{}, false, err
	}
	plain, err := seal.Open(v.store.wrapper, sealed, offlineListContext(name))
	if err != nil {
		return offlineListRecord{}, false, err
	}
	var record offlineListRecord
	if err := json.Unmarshal(plain, &record); err != nil {
		return offlineListRecord{}, false, err
	}
	return record, true, nil
}

func (v *OfflineBreakglassVault) writeOfflineList(name string, record offlineListRecord) error {
	encoded, err := json.Marshal(record)
	if err != nil {
		return err
	}
	sealed, err := seal.Seal(v.store.wrapper, encoded, offlineListContext(name))
	if err != nil {
		return err
	}
	path := v.offlineListPath(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return durableReplace(path, sealed)
}
