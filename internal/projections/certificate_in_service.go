// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
)

// EventCertificateInServiceAgain says that a rollback or a repeated installation put a
// certificate back into service, and which certificates are not in service any more. The
// delivery receipts that show it do not write certificates themselves: a delivery runs beside
// issuance, and only an event that takes the tenant's certificate order before it is appended
// (certificateMetadataEventTypes) may change a certificate.
const EventCertificateInServiceAgain = "certificate.in_service_again"

// CertificateInServiceAgain names certificates by fingerprint.
type CertificateInServiceAgain struct {
	// Restored is in service again.
	Restored string `json:"restored,omitempty"`
	// Superseded are not in service any more.
	Superseded []string `json:"superseded,omitempty"`
}

// ValidateCertificateInServiceAgain accepts only full fingerprints, each named once.
func ValidateCertificateInServiceAgain(pl CertificateInServiceAgain) error {
	named := map[string]bool{}
	fingerprints := pl.Superseded
	if pl.Restored != "" {
		fingerprints = append([]string{pl.Restored}, fingerprints...)
	}
	for _, fingerprint := range fingerprints {
		if !lowerSHA256.MatchString(fingerprint) || named[fingerprint] {
			return errors.New("a return to service names each certificate once, by its SHA-256 fingerprint")
		}
		named[fingerprint] = true
	}
	if len(named) == 0 || len(named) > MaxCertificatePresenceChanges {
		return fmt.Errorf("a return to service names 1 to %d certificates", MaxCertificatePresenceChanges)
	}
	return nil
}

func (p *Projector) applyCertificateInServiceAgainTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventCertificateInServiceAgain {
		return false, nil
	}
	var pl CertificateInServiceAgain
	if err := decode(e, &pl); err != nil {
		return true, err
	}
	if err := ValidateCertificateInServiceAgain(pl); err != nil {
		return true, fmt.Errorf("projections: %s: %w", e.Type, err)
	}
	return true, p.store.ApplyCertificateInServiceAgainTx(ctx, tx, e.TenantID, pl.Restored, pl.Superseded, e.Time)
}
