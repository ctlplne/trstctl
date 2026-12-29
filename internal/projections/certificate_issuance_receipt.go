// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// This pass is bounded by the same retained history cut as startup catch-up.
// Missing source events leave NULL summaries and an unverifiable recount. Do
// not rebuild or erase the rest of the product merely to backfill invoice facts.
func (p *Projector) backfillCertificateIssuanceReceipts(ctx context.Context, log *events.Log, through uint64) error {
	needed, err := p.store.CertificateIssuanceReceiptsNeedBackfill(ctx)
	if err != nil || !needed {
		return err
	}
	return replayProjectionThrough(ctx, log, 0, through, func(e events.Event) error {
		dependent, err := CertificateMetadataEvent(e)
		if err != nil {
			return err
		}
		if !dependent && e.Type != EventCAEndEntityIssued && e.Type != EventCAIssuedCertificate {
			return nil
		}
		return p.store.BackfillCertificateIssuanceReceipt(ctx, e, func() (store.CertificateIssuanceReceipt, error) {
			return certificateIssuanceReceipt(e)
		})
	})
}

// A successful managed-leaf mint is an immutable certificate recording, not an
// identity's initial state transition. Re-observation and revocation do not
// create mints. Public DER binds the fingerprint; no private key is inspected.
func certificateIssuanceReceipt(e events.Event) (store.CertificateIssuanceReceipt, error) {
	summary, err := classifyCertificateIssuance(e)
	if err != nil {
		return summary, err
	}
	summary.IssuanceKeyDigest, summary.EvidenceFingerprint, err = certificateReceiptLookup(e)
	return summary, err
}

// certificateReceiptLookup reads what an issuance event is later found by.
func certificateReceiptLookup(e events.Event) (keyDigest, fingerprint string, err error) {
	switch e.Type {
	case EventCertificateRecorded, EventCAEndEntityIssued, EventCAIssuedCertificate, EventCACertificateInventoryRecovered, EventCACertificateTakenBack:
	default:
		return "", "", nil
	}
	var fields struct {
		Fingerprint string `json:"fingerprint"`
		Key         string `json:"issuance_idempotency_key"`
	}
	if err := json.Unmarshal(e.Data, &fields); err != nil {
		return "", "", fmt.Errorf("projections: decode certificate evidence %s: %w", e.ID, err)
	}
	if e.Type == EventCertificateRecorded && fields.Key != "" {
		keyDigest = IssuanceKeyDigest(fields.Key)
	}
	return keyDigest, fields.Fingerprint, nil
}

// IssuanceKeyDigest is how a receipt names an issuance key.
func IssuanceKeyDigest(key string) string { return crypto.SHA256Hex([]byte(key)) }

func classifyCertificateIssuance(e events.Event) (store.CertificateIssuanceReceipt, error) {
	summary := store.CertificateIssuanceReceipt{Status: "not_mint"}
	if e.Type == EventCACertificateInventoryRecovered || e.Type == EventCACertificateTakenBack {
		// Both inventory a leaf that an earlier event minted, even one that is lost.
		return summary, nil
	}
	if (e.Type == EventCAIssuedCertificate && schemaVersionOf(e) != CASecretInventorySchemaVersion) ||
		(e.Type == EventCAEndEntityIssued && !caevent.ManagedLeafInventoryVersion(schemaVersionOf(e))) {
		summary.Status = "unverifiable"
		if schemaVersionOf(e) != CAIssuedCertificateEvidenceSchemaVersion {
			return summary, nil
		}
		var issued CAIssuedCertificate
		if err := decode(e, &issued); err != nil {
			return summary, err
		}
		if issued.CAID == "" || issued.Serial == "" || e.Time.IsZero() || len(issued.CertificateDER) == 0 {
			return summary, nil
		}
		info, err := certinfo.Inspect(issued.CertificateDER)
		if err != nil || info.SHA256Fingerprint != issued.Fingerprint || info.SerialNumber != issued.Serial {
			return summary, nil
		}
		if info.IsCA {
			return store.CertificateIssuanceReceipt{Status: "not_mint"}, nil
		}
		summary.Status, summary.Fingerprint, summary.Time = "mint", &issued.Fingerprint, &e.Time
		managed, err := LegacyManagedCALeafEvidence(e)
		if err != nil {
			return summary, err
		}
		summary.LegacyInventoryProjected = managed
		return summary, nil
	}
	material, recording, err := CertificateRecordingMaterial(e)
	if err != nil || !recording {
		return summary, err
	}
	if material.ObservationOnly {
		return summary, nil
	}
	source := material.Source
	if source != "issued" && source != "edge-delegation" &&
		!strings.HasPrefix(source, "protocol:") && !strings.HasPrefix(source, "attested:") &&
		!strings.HasPrefix(source, "broker:") && !strings.HasPrefix(source, "ephemeral:") &&
		!strings.HasPrefix(source, "external-ca:") {
		return summary, nil
	}
	summary.Status = "unverifiable"
	if e.Time.IsZero() || material.Fingerprint == "" || len(material.CertificateDER) == 0 {
		return summary, nil
	}
	info, err := certinfo.Inspect(material.CertificateDER)
	if err != nil || info.SHA256Fingerprint != material.Fingerprint {
		return summary, nil
	}
	if info.IsCA {
		return store.CertificateIssuanceReceipt{Status: "not_mint"}, nil
	}
	summary.Status, summary.Fingerprint, summary.Time = "mint", &material.Fingerprint, &e.Time
	return summary, nil
}

// errFillWindowFull ends one batch's read of the log once it is full.
var errFillWindowFull = errors.New("projections: certificate receipt fill window full")

// certificateReceiptFillWindow bounds the events one batch reads: unfilled
// receipts can lie far apart, with filled ones between them.
const certificateReceiptFillWindow = 4 * store.CertificateMetadataReceiptBatchLimit

// FillCertificateReceiptLookups completes one batch of a tenant's receipts that
// lack their lookup fields, from the retained events. It reports whether more
// remain. Until none remain, lookups for the tenant read the history instead.
func (p *Projector) FillCertificateReceiptLookups(ctx context.Context, log *events.Log, tenantID string) (more bool, err error) {
	err = log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		batch, err := p.store.UnfilledCertificateReceipts(readCtx, tenantID, head)
		if err != nil || len(batch) == 0 {
			return err
		}
		listed := make(map[uint64]bool, len(batch))
		for _, position := range batch {
			listed[position.Sequence] = true
		}
		var fills []store.CertificateReceiptFill
		read, through := 0, batch[len(batch)-1].Sequence
		err = log.ReplayTenantTypesThrough(readCtx, tenantID, batch[0].Sequence, through,
			[]string{EventCertificateRecorded, EventCAEndEntityIssued, EventCAIssuedCertificate, EventCACertificateInventoryRecovered, EventCACertificateTakenBack},
			func(e events.Event) error {
				if read++; listed[e.Sequence] {
					keyDigest, fingerprint, err := certificateReceiptLookup(e)
					if err != nil {
						return err
					}
					fills = append(fills, store.CertificateReceiptFill{Event: e, IssuanceKeyDigest: keyDigest, EvidenceFingerprint: fingerprint})
				}
				if read >= certificateReceiptFillWindow || len(fills) == store.CertificateMetadataReceiptBatchLimit {
					through = e.Sequence
					return errFillWindowFull
				}
				return nil
			})
		if err != nil && !errors.Is(err, errFillWindowFull) {
			return err
		}
		reached := 0
		for reached < len(batch) && batch[reached].Sequence <= through {
			reached++
		}
		more = true
		return p.store.FillCertificateReceipts(readCtx, tenantID, batch[:reached], fills)
	})
	return more, err
}
