// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventCertificatePresenceChanged says what a finished scan showed about certificates that the
// inventory holds already. The events of a scan do not write certificates themselves: a scan
// runs beside issuance, and only an event that takes the tenant's certificate order before it is
// appended (certificateMetadataEventTypes) may change a certificate.
const EventCertificatePresenceChanged = "certificate.presence.changed"

// MaxCertificatePresenceChanges bounds the certificates that one event names.
const MaxCertificatePresenceChanges = 500

// CertificatePresenceChanged names certificates by fingerprint.
type CertificatePresenceChanged struct {
	RunID string `json:"run_id"`
	// NotFound are certificates that a scan alone knew and that no complete scan finds any more.
	NotFound []string `json:"not_found,omitempty"`
	// Replaced are certificates that a scan alone knew, that no complete scan finds any more, and that
	// trstctl replaced at their place with a certificate of its own.
	Replaced []string `json:"replaced,omitempty"`
	// InUse were not found, or known from a trust store only, and the run met them again.
	InUse []string `json:"in_use,omitempty"`
	// ReplacedByScan are certificates that a scan alone knew and that the scan no longer finds at
	// the address where it read them, because it read another certificate there.
	ReplacedByScan []store.CertificateReplacedByScan `json:"replaced_by_scan,omitempty"`
}

// ValidateCertificatePresenceChanged accepts only full fingerprints, each named once.
func ValidateCertificatePresenceChanged(pl CertificatePresenceChanged) error {
	if !canonicalUUID(pl.RunID) {
		return errors.New("a change of presence names the scan that showed it")
	}
	// Enforce the event limit before allocating the lookup table or
	// expanding the per-address replacements.
	count := 0
	for _, n := range []int{len(pl.NotFound), len(pl.Replaced), len(pl.InUse), len(pl.ReplacedByScan)} {
		if n > MaxCertificatePresenceChanges-count {
			return fmt.Errorf("a change of presence names 1 to %d certificates", MaxCertificatePresenceChanges)
		}
		count += n
	}
	if count == 0 {
		return fmt.Errorf("a change of presence names 1 to %d certificates", MaxCertificatePresenceChanges)
	}
	lists := [][]string{pl.NotFound, pl.Replaced, pl.InUse}
	for _, change := range pl.ReplacedByScan {
		if !lowerSHA256.MatchString(change.By) || change.Address == "" || len(change.Address) > 300 {
			return errors.New("a certificate replaced at an address names the certificate read there and the address")
		}
		lists = append(lists, []string{change.Fingerprint})
	}
	named := make(map[string]bool, count)
	for _, list := range lists {
		for _, fingerprint := range list {
			if !lowerSHA256.MatchString(fingerprint) || named[fingerprint] {
				return errors.New("a change of presence names each certificate once, by its SHA-256 fingerprint")
			}
			named[fingerprint] = true
		}
	}
	return nil
}

func (p *Projector) applyCertificatePresenceChangedTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventCertificatePresenceChanged {
		return false, nil
	}
	var pl CertificatePresenceChanged
	if err := decode(e, &pl); err != nil {
		return true, err
	}
	if err := ValidateCertificatePresenceChanged(pl); err != nil {
		return true, fmt.Errorf("projections: %s: %w", e.Type, err)
	}
	return true, p.store.ApplyCertificatePresenceTx(ctx, tx, e.TenantID, pl.NotFound, pl.Replaced, pl.InUse, pl.ReplacedByScan, e.Time)
}
