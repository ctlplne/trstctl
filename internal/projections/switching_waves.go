// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/store"
)

// Renewal waves of a switching import (A265): a wave cut over, naming the one
// identity trstctl keeps for each of its rows, and a wave rolled back.
const (
	EventSwitchingWaveCutOver    = "switching.wave.cut_over"
	EventSwitchingWaveRolledBack = "switching.wave.rolled_back"
	EventSwitchingWaveCompleted  = "switching.wave.completed"
)

// SwitchingWaveCutOver is the payload of switching.wave.cut_over.
type SwitchingWaveCutOver struct {
	WaveID        string                   `json:"wave_id"`
	ImportID      string                   `json:"import_id"`
	Name          string                   `json:"name"`
	IssuerID      string                   `json:"issuer_id"`
	PreviewDigest string                   `json:"preview_digest"`
	Rows          []store.SwitchingWaveRow `json:"rows"`
	CreatedBy     string                   `json:"created_by"`
}

const SwitchingWaveAuthorityVersion = 2
const SwitchingWaveReviewVersion = 3

type SwitchingWaveCutOverAtAuthority struct {
	SwitchingWaveCutOver
	Authority store.SwitchingWaveAuthority `json:"issuer"`
}

type SwitchingWaveCutOverWithReview struct {
	SwitchingWaveCutOverAtAuthority
	Assignments []store.SwitchingWaveAssignment `json:"reviewed_assignments"`
}

type SwitchingWaveCompleted struct {
	WaveID string `json:"wave_id"`
}

// SwitchingWaveRolledBack is the payload of switching.wave.rolled_back.
type SwitchingWaveRolledBack struct {
	WaveID       string `json:"wave_id"`
	Reason       string `json:"reason"`
	RolledBackBy string `json:"rolled_back_by"`
}

// SwitchingWaveWithdrawalVersion adds evidence for the completed rollback.
// Keep historical events distinct from a measured zero.
const SwitchingWaveWithdrawalVersion = 2

type SwitchingWaveRolledBackWithCount struct {
	SwitchingWaveRolledBack
	Withdrawn int `json:"withdrawn"`
}

func init() {
	for _, typ := range []string{EventSwitchingWaveCutOver, EventSwitchingWaveRolledBack, EventSwitchingWaveCompleted} {
		knownSchemaVersions[typ] = map[int]bool{1: true}
	}
	knownSchemaVersions[EventSwitchingWaveCutOver][SwitchingWaveAuthorityVersion] = true
	knownSchemaVersions[EventSwitchingWaveCutOver][SwitchingWaveReviewVersion] = true
	knownSchemaVersions[EventSwitchingWaveRolledBack][SwitchingWaveWithdrawalVersion] = true
}

func (p *Projector) applySwitchingWaveTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	switch e.Type {
	case EventSwitchingWaveCutOver:
		var d SwitchingWaveCutOverWithReview
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if e.SchemaVersion == SwitchingWaveReviewVersion {
			if err := validateSwitchingWaveReview(d); err != nil {
				return true, err
			}
		} else if d.Assignments != nil {
			return true, fmt.Errorf("projections: reviewed wave assignments require version %d", SwitchingWaveReviewVersion)
		}
		if e.SchemaVersion == SwitchingWaveAuthorityVersion || e.SchemaVersion == SwitchingWaveReviewVersion {
			if d.Authority.ID == "" || (d.Authority.Source != "platform" && d.Authority.Source != "private" && d.Authority.Source != "external") {
				return true, fmt.Errorf("projections: %s requires an exact signing authority", e.Type)
			}
		} else if d.Authority != (store.SwitchingWaveAuthority{}) {
			return true, fmt.Errorf("projections: %s authority requires version %d", e.Type, SwitchingWaveAuthorityVersion)
		}
		return true, p.store.ApplySwitchingWaveCutOverTx(ctx, tx, e.TenantID, store.SwitchingWave{
			ID: d.WaveID, ImportID: d.ImportID, Name: d.Name, IssuerID: d.IssuerID, Authority: d.Authority,
			ReviewedAssignments: d.Assignments, PreviewDigest: d.PreviewDigest, CreatedBy: d.CreatedBy, CreatedAt: e.Time,
		}, d.Rows, e.Sequence)
	case EventSwitchingWaveCompleted:
		var d SwitchingWaveCompleted
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		return true, p.store.ApplySwitchingWaveCompletedTx(ctx, tx, e.TenantID, d.WaveID, e.Time, e.Sequence)
	case EventSwitchingWaveRolledBack:
		var d struct {
			SwitchingWaveRolledBack
			Withdrawn *int `json:"withdrawn"`
		}
		if err := json.Unmarshal(e.Data, &d); err != nil {
			return true, fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		if e.SchemaVersion == SwitchingWaveWithdrawalVersion {
			if d.Withdrawn == nil || *d.Withdrawn < 0 {
				return true, fmt.Errorf("projections: %s requires a non-negative withdrawal count", e.Type)
			}
		} else if d.Withdrawn != nil {
			return true, fmt.Errorf("projections: withdrawal evidence requires version %d", SwitchingWaveWithdrawalVersion)
		}
		return true, p.store.ApplySwitchingWaveRolledBackTx(ctx, tx, e.TenantID, d.WaveID, d.RolledBackBy, d.Reason, d.Withdrawn, e.Time, e.Sequence)
	}
	return false, nil
}

// Reviewed assignments use the same sorted rows the cutover actually reserved.
func validateSwitchingWaveReview(d SwitchingWaveCutOverWithReview) error {
	if len(d.Assignments) == 0 || len(d.Assignments) > 100 || len(d.Assignments) != len(d.Rows) {
		return fmt.Errorf("projections: reviewed assignments must cover all reserved wave rows")
	}
	for i, a := range d.Assignments {
		if a.Row < 1 || a.TargetID == "" || a.Row != d.Rows[i].Row || a.TargetID != d.Rows[i].TargetID || (i > 0 && d.Assignments[i-1].Row >= a.Row) {
			return fmt.Errorf("projections: reviewed assignment differs from reserved row %d", i+1)
		}
	}
	return nil
}

func addSwitchingWavePrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const (
		exact  = events.PrivacyFieldIdentityExact
		opaque = events.PrivacyFieldOpaqueExact
		text   = events.PrivacyFieldFreeTextClear
	)
	policies[privacyEventPolicyKey{EventSwitchingWaveCutOver, 1}] = privacyRules(
		privacyRule("/wave_id", opaque), privacyRule("/import_id", opaque), privacyRule("/name", text),
		privacyRule("/issuer_id", opaque), privacyRule("/preview_digest", opaque), privacyRule("/rows/*/row_number", opaque),
		privacyRule("/rows/*/identity_id", opaque), privacyRule("/rows/*/target_id", opaque),
		privacyRule("/rows/*/imported_fingerprint", opaque), privacyRule("/created_by", exact))
	rules := slices.Clone(policies[privacyEventPolicyKey{EventSwitchingWaveCutOver, 1}].Rules)
	policies[privacyEventPolicyKey{EventSwitchingWaveCutOver, SwitchingWaveAuthorityVersion}] = privacyRules(
		append(rules, privacyRule("/issuer/source", opaque), privacyRule("/issuer/id", opaque))...)
	review := slices.Clone(policies[privacyEventPolicyKey{EventSwitchingWaveCutOver, SwitchingWaveAuthorityVersion}].Rules)
	policies[privacyEventPolicyKey{EventSwitchingWaveCutOver, SwitchingWaveReviewVersion}] = privacyRules(append(review,
		privacyRule("/reviewed_assignments/*/row_number", opaque), privacyRule("/reviewed_assignments/*/target_id", opaque),
		privacyRule("/reviewed_assignments/*/profile_name", text))...)
	policies[privacyEventPolicyKey{EventSwitchingWaveCompleted, 1}] = privacyRules(privacyRule("/wave_id", opaque))
	policies[privacyEventPolicyKey{EventSwitchingWaveRolledBack, 1}] = privacyRules(
		privacyRule("/wave_id", opaque), privacyRule("/reason", text), privacyRule("/rolled_back_by", exact))
	rollback := slices.Clone(policies[privacyEventPolicyKey{EventSwitchingWaveRolledBack, 1}].Rules)
	policies[privacyEventPolicyKey{EventSwitchingWaveRolledBack, SwitchingWaveWithdrawalVersion}] = privacyRules(append(rollback, privacyRule("/withdrawn", opaque))...)
}

func addSwitchingWavePrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventSwitchingWaveCutOver, 1}] = privacyPayloadShape[SwitchingWaveCutOver]()
	shapes[privacyEventPolicyKey{EventSwitchingWaveCutOver, SwitchingWaveAuthorityVersion}] = privacyPayloadShape[SwitchingWaveCutOverAtAuthority]()
	shapes[privacyEventPolicyKey{EventSwitchingWaveCutOver, SwitchingWaveReviewVersion}] = privacyPayloadShape[SwitchingWaveCutOverWithReview]()
	shapes[privacyEventPolicyKey{EventSwitchingWaveCompleted, 1}] = privacyPayloadShape[SwitchingWaveCompleted]()
	shapes[privacyEventPolicyKey{EventSwitchingWaveRolledBack, 1}] = privacyPayloadShape[SwitchingWaveRolledBack]()
	shapes[privacyEventPolicyKey{EventSwitchingWaveRolledBack, SwitchingWaveWithdrawalVersion}] = privacyPayloadShape[SwitchingWaveRolledBackWithCount]()
}
