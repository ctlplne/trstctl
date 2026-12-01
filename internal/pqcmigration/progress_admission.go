// SPDX-License-Identifier: BUSL-1.1

package pqcmigration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto/tlsprobe"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/store"
)

// Validate runs the same in-memory transition on a detached snapshot. The
// producer can reject a progress event without advancing the served fold.
func (p *ProgressProjection) Validate(ctx context.Context, ev eventspec.Event) error {
	if p == nil || !progressEventType(ev.Type) {
		return nil
	}
	p.mu.RLock()
	preview := &ProgressProjection{
		items: maps.Clone(p.items), preparedEvents: maps.Clone(p.preparedEvents),
		completedEvents: maps.Clone(p.completedEvents), rollbackEvents: maps.Clone(p.rollbackEvents),
		certificateEvents:         maps.Clone(p.certificateEvents),
		certificateRenewalEvents:  maps.Clone(p.certificateRenewalEvents),
		certificateRollbackEvents: maps.Clone(p.certificateRollbackEvents),
		certificateStateEvents:    maps.Clone(p.certificateStateEvents),
		pendingEvents:             maps.Clone(p.pendingEvents), runStarts: maps.Clone(p.runStarts),
		heldCutovers:         maps.Clone(p.heldCutovers),
		projectCompletedHook: func(context.Context, eventspec.Event, TLSFindingCompleted) error { return nil },
		projectRollbackHook:  func(context.Context, eventspec.Event, TLSFindingRollbackCompleted) error { return nil },
	}
	p.mu.RUnlock()
	return preview.Apply(ctx, ev)
}

// PreviewTx previews durable CBOM writes inside the producer's savepoint. The
// caller always rolls that savepoint back before publishing the event.
func (p *ProgressProjection) PreviewTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	if p == nil || !progressEventType(ev.Type) {
		return nil
	}
	if tx == nil {
		return errors.New("pqcmigration: progress preview transaction is unavailable")
	}
	if err := p.Validate(ctx, ev); err != nil {
		return err
	}
	return p.projectProgressSQLTx(ctx, tx, ev)
}

func (p *ProgressProjection) projectProgressSQLTx(ctx context.Context, tx pgx.Tx, ev eventspec.Event) error {
	switch ev.Type {
	case EventTLSFindingCompleted:
		var completed TLSFindingCompleted
		if err := json.Unmarshal(ev.Data, &completed); err != nil {
			return err
		}
		intent := completed.Intent
		if p.store == nil || intent.RunID == "" || intent.AssetID == "" {
			return errors.New("pqcmigration: TLS completion requires store, run_id, and asset_id")
		}
		protocol, cipher := intent.AssetProtocol, intent.Cipher
		switch intent.FindingKind {
		case "protocol":
			protocol = completed.Receipt.Observed.MinimumVersion
		case "cipher":
			if completed.Served != nil {
				cipher = tlsprobe.CipherSuiteName(completed.Served.CipherSuite)
			} else {
				cipher = strings.Join(completed.Receipt.Observed.CipherSuites, ",")
			}
		default:
			return fmt.Errorf("pqcmigration: unsupported TLS finding kind %q", intent.FindingKind)
		}
		return p.store.ApplyCryptoAssetMigratedTx(ctx, tx, store.CryptoAsset{
			ID: intent.AssetID, TenantID: ev.TenantID, Kind: intent.Kind, Location: intent.Location,
			Algorithm: intent.Algorithm, KeyBits: intent.KeyBits, Protocol: protocol, Cipher: cipher,
			Library: intent.Library, Strength: "strong", QuantumVulnerable: false, OutOfPolicy: false,
			Reasons: []string{"PQC TLS posture read back from " + intent.Connector + " target " + intent.TargetID + " in run " + intent.RunID},
		}, ev.Sequence, eventTime(ev))
	case EventTLSFindingRollbackCompleted:
		var completed TLSFindingRollbackCompleted
		if err := json.Unmarshal(ev.Data, &completed); err != nil {
			return err
		}
		if p.store == nil || completed.RunID == "" || len(completed.Restores) == 0 {
			return errors.New("pqcmigration: TLS rollback completion requires store, run_id, and restores")
		}
		for _, restore := range completed.Restores {
			if err := p.store.ApplyCryptoAssetRolledBackTx(ctx, tx, store.CryptoAsset{
				ID: restore.AssetID, TenantID: ev.TenantID, Kind: restore.Kind, Location: restore.Location,
				Algorithm: restore.Algorithm, KeyBits: restore.KeyBits, Protocol: restore.Protocol,
				Cipher: restore.Cipher, Library: restore.Library, Strength: restore.Strength,
				QuantumVulnerable: restore.QuantumVulnerable, OutOfPolicy: restore.OutOfPolicy,
				Reasons: append([]string(nil), restore.Reasons...),
			}, ev.Sequence, eventTime(ev)); err != nil {
				return err
			}
		}
	case EventCertificateFindingApplied:
		var completed CertificateFindingApplied
		if err := json.Unmarshal(ev.Data, &completed); err != nil {
			return err
		}
		if p.store == nil {
			return errors.New("pqcmigration: certificate projection store is unavailable")
		}
		return p.store.ApplyCryptoAssetMigratedTx(ctx, tx, store.CryptoAsset{
			ID: completed.After.ID, TenantID: ev.TenantID, Kind: completed.After.Kind,
			Location: completed.After.Location, CertificateFingerprint: completed.After.CertificateFingerprint,
			Algorithm: completed.After.Algorithm, KeyBits: completed.After.KeyBits,
			Protocol: completed.After.Protocol, Cipher: completed.After.Cipher, Library: completed.After.Library,
			Strength: completed.After.Strength, QuantumVulnerable: completed.After.QuantumVulnerable,
			OutOfPolicy: completed.After.OutOfPolicy, Reasons: completed.After.Reasons,
		}, ev.Sequence, eventTime(ev))
	case EventCertificateFindingRenewed:
		var renewed CertificateFindingRenewed
		if err := json.Unmarshal(ev.Data, &renewed); err != nil {
			return err
		}
		if p.store == nil {
			return errors.New("pqcmigration: certificate projection store is unavailable")
		}
		return p.store.ApplyCryptoAssetMigratedTx(ctx, tx, store.CryptoAsset{
			ID: renewed.After.ID, TenantID: ev.TenantID, Kind: renewed.After.Kind,
			Location: renewed.After.Location, CertificateFingerprint: renewed.After.CertificateFingerprint,
			Algorithm: renewed.After.Algorithm, KeyBits: renewed.After.KeyBits,
			Protocol: renewed.After.Protocol, Cipher: renewed.After.Cipher, Library: renewed.After.Library,
			Strength: renewed.After.Strength, QuantumVulnerable: renewed.After.QuantumVulnerable,
			OutOfPolicy: renewed.After.OutOfPolicy, Reasons: renewed.After.Reasons,
		}, ev.Sequence, eventTime(ev))
	case EventCertificateFindingRolledBack:
		var restored CertificateFindingRolledBack
		if err := json.Unmarshal(ev.Data, &restored); err != nil {
			return err
		}
		if p.store == nil {
			return errors.New("pqcmigration: certificate projection store is unavailable")
		}
		return p.store.ApplyCryptoAssetRolledBackTx(ctx, tx, store.CryptoAsset{
			ID: restored.Restored.ID, TenantID: ev.TenantID, Kind: restored.Restored.Kind,
			Location: restored.Restored.Location, CertificateFingerprint: restored.Restored.CertificateFingerprint,
			Algorithm: restored.Restored.Algorithm, KeyBits: restored.Restored.KeyBits,
			Protocol: restored.Restored.Protocol, Cipher: restored.Restored.Cipher, Library: restored.Restored.Library,
			Strength: restored.Restored.Strength, QuantumVulnerable: restored.Restored.QuantumVulnerable,
			OutOfPolicy: restored.Restored.OutOfPolicy, Reasons: restored.Restored.Reasons,
		}, ev.Sequence, eventTime(ev))
	}
	return nil
}
