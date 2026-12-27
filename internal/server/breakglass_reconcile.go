// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/breakglass"
	"trstctl.com/trstctl/internal/breakglass/offline"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// reconcileVerifiedBreakglassBundles is the common event write path for both
// offline-only and online-custody deployments. Callers verify every signature
// against their pinned trust set before entering this function.
func reconcileVerifiedBreakglassBundles(ctx context.Context, tenantID string, bundles []breakglass.Bundle, st *store.Store, log *events.Log,
	named map[string]bool) (int, error) {
	if st == nil || log == nil {
		return 0, errors.New("breakglass: reconciliation requires PostgreSQL and the event log")
	}
	// A conflicting repeated request ID must reject the whole batch before its
	// first event. The signature covers the request ID, while the digest below
	// also fences the complete transported bundle, including its signature.
	seen := make(map[string]string, len(bundles))
	for _, bundle := range bundles {
		if bundle.RequestID == "" {
			return 0, fmt.Errorf("%w: bundle request_id is empty", api.ErrBreakglassInvalidBundle)
		}
		digest, err := offline.FenceDigest(bundle)
		if err != nil {
			return 0, fmt.Errorf("%w: %v", api.ErrBreakglassInvalidBundle, err)
		}
		if prior, ok := seen[bundle.RequestID]; ok && prior != digest {
			return 0, fmt.Errorf("%w: batch contains conflicting bundles for request_id %q", api.ErrBreakglassInvalidBundle, bundle.RequestID)
		}
		seen[bundle.RequestID] = digest
	}

	reconciled := 0
	for _, bundle := range bundles {
		added, err := reconcileVerifiedBreakglassBundle(ctx, tenantID, bundle, seen[bundle.RequestID], st, log)
		if err != nil {
			return reconciled, err
		}
		if added {
			reconciled++
		}
		if err := recordEmergencyCertificate(ctx, tenantID, bundle, named[bundle.RequestID], st, log); err != nil {
			return reconciled, err
		}
		// Keyed by the request, so a repeat after a failure tells nobody twice.
		if err := tellOfEmergencyCertificate(ctx, tenantID, bundle, st); err != nil {
			return reconciled, err
		}
	}
	return reconciled, nil
}

func reconcileVerifiedBreakglassBundle(ctx context.Context, tenantID string, bundle breakglass.Bundle, digest string, st *store.Store, log *events.Log) (bool, error) {
	identity, err := json.Marshal(struct {
		TenantID  string `json:"tenant_id"`
		RequestID string `json:"request_id"`
	}{tenantID, bundle.RequestID})
	if err != nil {
		return false, err
	}
	eventID := "breakglass-reconcile-v1-" + crypto.SHA256Hex(identity)
	schemaVersion := projections.BreakglassReconcileEventSchemaVersion
	if bundle.Version == 2 {
		schemaVersion = projections.BreakglassOfflineEvidenceEventSchemaVersion
	}
	data, err := breakglassReconcileData(bundle, digest, bundle.IssuedAt.UTC())
	if err != nil {
		return false, err
	}
	// N0118: events recorded before the fence digest covered only the signed
	// manifest carry a digest of the whole JSON bundle and the issued_at in the
	// bundle's own zone. The same bundle on replay must still match them.
	legacyRaw, err := json.Marshal(bundle)
	if err != nil {
		return false, err
	}
	legacyData, err := breakglassReconcileData(bundle, crypto.SHA256Hex(legacyRaw), bundle.IssuedAt)
	if err != nil {
		return false, err
	}
	added := false
	err = st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// A tenant-scoped PostgreSQL lock serializes replicas for this signed
		// request ID. The immutable event remains the state of record; this lock
		// is only a short-lived coordination fence, not a mutable status row.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			"breakglass-reconcile\x1f"+tenantID+"\x1f"+bundle.RequestID); err != nil {
			return err
		}
		prior, found, err := log.EventByID(ctx, eventID)
		if err != nil {
			return err // An identity projection behind the log fails closed.
		}
		if found {
			if prior.TenantID != tenantID || prior.Type != projections.EventBreakglassIssued ||
				prior.SchemaVersion != schemaVersion || (!bytes.Equal(prior.Data, data) && !bytes.Equal(prior.Data, legacyData)) {
				return fmt.Errorf("%w: request_id %q has a different reconciliation event", store.ErrIdempotencyConflict, bundle.RequestID)
			}
			return nil
		}
		candidate := events.Event{
			ID: eventID, Type: projections.EventBreakglassIssued, TenantID: tenantID,
			SchemaVersion: schemaVersion, Data: data, Time: time.Now().UTC(),
		}
		canonical, err := log.Append(ctx, candidate)
		if err != nil {
			return err
		}
		if canonical.TenantID != tenantID || canonical.Type != candidate.Type ||
			canonical.SchemaVersion != candidate.SchemaVersion || !bytes.Equal(canonical.Data, data) {
			return fmt.Errorf("%w: request_id %q resolved to a different event", store.ErrIdempotencyConflict, bundle.RequestID)
		}
		// Append can return an existing canonical message when its NATS
		// duplicate window catches a concurrent or retried writer.
		added = canonical.Time.Equal(candidate.Time)
		return nil
	})
	return added, err
}

// breakglassReconcileData is the reconciliation event body for a bundle; the
// v2 body also carries the full offline bundle as evidence.
func breakglassReconcileData(bundle breakglass.Bundle, digest string, issuedAt time.Time) ([]byte, error) {
	if bundle.Version == 2 {
		return json.Marshal(struct {
			RequestID     string            `json:"request_id"`
			Subject       string            `json:"subject"`
			Reason        string            `json:"reason"`
			IssuedAt      string            `json:"issued_at"`
			Approvals     int               `json:"approvals"`
			BundleSHA256  string            `json:"bundle_sha256"`
			OfflineBundle breakglass.Bundle `json:"offline_bundle"`
		}{bundle.RequestID, bundle.Subject, bundle.Reason, issuedAt.Format(time.RFC3339), len(bundle.Approvals), digest, bundle})
	}
	return json.Marshal(struct {
		RequestID    string `json:"request_id"`
		Subject      string `json:"subject"`
		Reason       string `json:"reason"`
		IssuedAt     string `json:"issued_at"`
		Approvals    int    `json:"approvals"`
		BundleSHA256 string `json:"bundle_sha256"`
	}{bundle.RequestID, bundle.Subject, bundle.Reason, issuedAt.Format(time.RFC3339), len(bundle.Approvals), digest})
}

// recordEmergencyCertificate keeps who asked for the certificate and which one it is, so that
// the console lists it and a scan knows it. A repeat records nothing more.
func recordEmergencyCertificate(ctx context.Context, tenantID string, bundle breakglass.Bundle, requesterNamed bool,
	st *store.Store, log *events.Log) error {
	info, err := certinfo.Inspect(bundle.CertDER)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrBreakglassInvalidBundle, err)
	}
	record := projections.BreakglassOfflineRecorded{RequestID: bundle.RequestID, Subject: bundle.Subject, Reason: bundle.Reason,
		Approvals: append([]string{}, bundle.Approvals...), Fingerprint: info.SHA256Fingerprint,
		Serial: info.SerialNumber, IssuedAt: bundle.IssuedAt.UTC(), NotAfter: info.NotAfter.UTC()}
	if bundle.OfflineRequest != nil {
		record.Requester = bundle.OfflineRequest.Requester
		record.RequesterNamed = requesterNamed
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	identity, err := json.Marshal([]string{tenantID, bundle.RequestID})
	if err != nil {
		return err
	}
	id := "breakglass-offline-recorded-" + crypto.SHA256Hex(identity)
	return st.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			"breakglass-reconcile\x1f"+tenantID+"\x1f"+bundle.RequestID); err != nil {
			return err
		}
		// The first record stands, so a later replay changes nothing.
		event, found, err := log.EventByID(ctx, id)
		if err != nil {
			return err
		}
		if !found {
			event, err = log.Append(ctx, events.Event{ID: id, Type: projections.EventBreakglassOfflineRecorded, TenantID: tenantID,
				Data: data, Time: time.Now().UTC()})
			if err != nil {
				return err
			}
		}
		return projections.New(st, projections.WithCanonicalEventSource(log)).ApplyTx(ctx, tx, event)
	})
}

// tellOfEmergencyCertificate tells the team's channels that an emergency
// certificate was issued, once its bundle is reconciled.
func tellOfEmergencyCertificate(ctx context.Context, tenantID string, bundle breakglass.Bundle, st *store.Store) error {
	requester := ""
	if bundle.OfflineRequest != nil {
		requester = " Requested by " + bundle.OfflineRequest.Requester + "."
	}
	key := "breakglass-told:" + bundle.RequestID
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindEmergencyCertificate, TenantID: tenantID, OperationID: key,
		Subject: bundle.Subject, Severity: notify.AlertSeverityCritical,
		Detail: fmt.Sprintf("An emergency certificate for %s was issued offline at %s. Reason: %s. Approved by %s.%s Replace it with an ordinary certificate before it ends.",
			bundle.Subject, notify.TimeText(bundle.IssuedAt), bundle.Reason, strings.Join(bundle.Approvals, ", "), requester)})
	if err != nil {
		return err
	}
	outbox := orchestrator.NewOutbox(st)
	return st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		done, err := st.OutboxKeyQueuedTx(ctx, tx, tenantID, key)
		if err != nil || done {
			return err
		}
		_, err = outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: notify.DestinationRevocation, IdempotencyKey: key, Payload: payload})
		return err
	})
}
