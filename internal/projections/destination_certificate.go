// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// EventDestinationCertificateConfirmed records that a person said that the certificate in
// a destination's files is theirs. The event's actor is that person.
const EventDestinationCertificateConfirmed = "deployment_target.certificate_confirmed"

// DestinationCertificateConfirmed is its payload.
type DestinationCertificateConfirmed struct {
	TargetID          string `json:"target_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
	Path              string `json:"path,omitempty"`
	WordOnly          bool   `json:"word_only,omitempty"`
}

func init() { knownSchemaVersions[EventDestinationCertificateConfirmed] = map[int]bool{1: true} }

func (p *Projector) applyDestinationCertificateTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	if e.Type != EventDestinationCertificateConfirmed {
		return false, nil
	}
	var pl DestinationCertificateConfirmed
	if err := json.Unmarshal(e.Data, &pl); err != nil {
		return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
	}
	if pl.TargetID == "" || len(pl.CertificateSHA256) != 64 {
		return true, fmt.Errorf("projections: %s needs a destination and a certificate", e.Type)
	}
	return true, p.store.ApplyTargetCertificateAnsweredTx(ctx, tx, e.TenantID, pl.TargetID,
		store.CertificateAnswer{CertificateSHA256: pl.CertificateSHA256, WordOnly: pl.WordOnly})
}

func addDestinationCertificatePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const opaque = events.PrivacyFieldOpaqueExact
	policies[privacyEventPolicyKey{EventDestinationCertificateConfirmed, 1}] = privacyRules(
		privacyRule("/target_id", opaque), privacyRule("/certificate_sha256", opaque),
		privacyRule("/path", events.PrivacyFieldSubjectToken), privacyRule("/word_only", opaque))
}

func addDestinationCertificatePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventDestinationCertificateConfirmed, 1}] = privacyPayloadShape[DestinationCertificateConfirmed]()
}
