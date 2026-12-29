// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// StoreKnownGood treats a logged certificate as expected when the tenant's
// inventory already contains it (by fingerprint, or by issuer and serial for a
// precertificate).
type StoreKnownGood struct {
	store *store.Store
}

// NewStoreKnownGood builds a KnownGood backed by the certificate inventory.
func NewStoreKnownGood(s *store.Store) *StoreKnownGood { return &StoreKnownGood{store: s} }

// IsKnown reports whether the certificate is already inventoried.
func (k *StoreKnownGood) IsKnown(ctx context.Context, tenantID string, e ctlog.Entry) (bool, error) {
	fp, issuer, serial := knownGoodKeys(e)
	return k.store.CertificateExists(ctx, tenantID, fp, issuer, serial)
}

// knownGoodKeys picks what an inventory match may rest on. A final certificate
// is known only by its fingerprint: issuer text plus serial is something a
// mis-issuing CA can copy from a certificate already in the inventory, so
// matching on it would let such a certificate pass unalerted (N0165). Only a
// precertificate, whose fingerprint differs from the certificate issued later,
// falls back to issuer and serial. The store treats empty values as no match.
func knownGoodKeys(e ctlog.Entry) (fingerprint, issuer, serial string) {
	if !e.Precert {
		return e.FingerprintSHA256, "", ""
	}
	return e.FingerprintSHA256, e.Issuer, e.SerialHex
}

// UnexpectedNextStep is what to do about a certificate trstctl did not order.
const UnexpectedNextStep = "Ask the owner of the name whether they ordered this certificate. If nobody did, revoke it at the " +
	"issuer named here, find out how control of the name was proved, and allow only your own CAs with CAA records"

// StoreAlerter raises CT findings onto the shared notification surface through
// the outbox (AN-6): the alert is enqueued on notify.DestinationCTLog — the same
// surface and Alert payload as expiration alerts — in its own transaction. The
// idempotency key names the certificate, not the log entry, so a certificate that several logs
// hold, as a precertificate and as a certificate, raises one alert that names the logs, and
// at-least-once delivery collapses to a single effect downstream (AN-5).
type StoreAlerter struct {
	store  *store.Store
	outbox *orchestrator.Outbox
}

// NewStoreAlerter builds an Alerter over the store and outbox.
func NewStoreAlerter(s *store.Store, ob *orchestrator.Outbox) *StoreAlerter {
	return &StoreAlerter{store: s, outbox: ob}
}

// Raise enqueues an unexpected-issuance alert.
func (a *StoreAlerter) Raise(ctx context.Context, tenantID string, f Finding) error {
	alert := notify.Alert{
		Kind:     notify.KindUnexpectedIssuance,
		TenantID: tenantID,
		Subject:  f.Subject,
		Serial:   f.Serial,
		NotAfter: f.NotAfter,
		Severity: notify.AlertSeverityCritical,
		Detail: fmt.Sprintf("unexpected certificate for watched domain %q in %s (issuer %q). %s.",
			f.MatchedDomain, logsPhrase(f), f.Issuer, UnexpectedNextStep),
	}
	// The watched name that matched is asked first, then every name in the certificate.
	owners, err := a.store.OwnersOfNames(ctx, tenantID, append([]string{f.MatchedDomain}, f.DNSNames...))
	if err != nil {
		return err
	}
	nameOwners(&alert, owners)
	payload, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	idem := "ct-cert:" + crypto.SHA256Hex([]byte(CertificateKey(f)))
	return a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		// The text names the logs seen so far, so a later sighting in another log is a different
		// text under the same key. The first alert stands; the log must still move on.
		queued, err := a.store.OutboxKeyQueuedTx(ctx, tx, tenantID, idem)
		if err != nil || queued {
			return err
		}
		_, err = a.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{
			TenantID:       tenantID,
			Destination:    notify.DestinationCTLog,
			IdempotencyKey: idem,
			Payload:        payload,
		})
		return err
	})
}

// namedOwners is how many owners the text of an alarm names.
const namedOwners = 10

// nameOwners puts every owner whose name is in the certificate on the alarm.
// They hear it on top of those who watch: whoever ordered the certificate chose
// its names, and must not choose by them who is told.
func nameOwners(alert *notify.Alert, owners []store.Owner) {
	if len(owners) == 0 {
		return
	}
	alert.OwnerID, alert.OwnerName, alert.OwnerEmail = owners[0].ID, owners[0].Name, owners[0].Email
	names := make([]string, 0, namedOwners)
	for i, owner := range owners {
		if i > 0 {
			alert.MoreOwnerIDs = append(alert.MoreOwnerIDs, owner.ID)
		}
		if i < namedOwners {
			names = append(names, oneline.Text(owner.Name, 120))
		}
	}
	list := strings.Join(names, ", ")
	if more := len(owners) - len(names); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	alert.Detail += " Owners of names in it: " + list + "."
}

// logsPhrase names the logs that hold the certificate: "CT log X (index 5)" for one, and the
// list of logs for several.
func logsPhrase(f Finding) string {
	if len(f.Logs) <= 1 {
		return fmt.Sprintf("CT log %s (index %d)", f.LogURL, f.Index)
	}
	return "CT logs " + strings.Join(f.Logs, ", ")
}

// StorePersistence adapts the certificate store to the Scheduler's Persistence
// seam: watched domains and CT-log checkpoints live in PostgreSQL (AN-1
// tenant-scoped), so monitoring resumes across restarts.
type StorePersistence struct {
	store          *store.Store
	boundedDomains []string
	boundedLogs    map[string]struct{}
	projectResults bool
}

// NewStorePersistence builds a Persistence backed by the store.
func NewStorePersistence(s *store.Store) *StorePersistence {
	return &StorePersistence{store: s, projectResults: true}
}

// NewStorePersistenceForWatchlist bounds one discovery-source run to that
// source's current domains and logs. The store still enforces the tenant's
// event-projected active set, while a second CT source cannot be polled or have
// findings attributed to this run by accident.
func NewStorePersistenceForWatchlist(s *store.Store, domains, logs []string) *StorePersistence {
	allowed := make(map[string]struct{}, len(logs))
	for _, logURL := range logs {
		allowed[logURL] = struct{}{}
	}
	return &StorePersistence{
		store:          s,
		boundedDomains: append([]string(nil), domains...),
		boundedLogs:    allowed,
		projectResults: false,
	}
}

// WatchedDomains returns the tenant's watched domains.
func (p *StorePersistence) WatchedDomains(ctx context.Context, tenantID string) ([]string, error) {
	if p.boundedDomains != nil {
		return append([]string(nil), p.boundedDomains...), nil
	}
	return p.store.ListWatchedDomains(ctx, tenantID)
}

// Checkpoints returns the tenant's tracked logs as LogStates.
func (p *StorePersistence) Checkpoints(ctx context.Context, tenantID string) ([]LogState, error) {
	cps, err := p.store.ListCTLogCheckpoints(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]LogState, len(cps))
	out = out[:0]
	for _, c := range cps {
		if p.boundedLogs != nil {
			if _, ok := p.boundedLogs[c.LogURL]; !ok {
				continue
			}
		}
		out = append(out, LogState{URL: c.LogURL, Checkpoint: c.NextIndex})
	}
	return out, nil
}

// SavePollResult persists one active log's progress or failure detail.
func (p *StorePersistence) SavePollResult(ctx context.Context, tenantID string, result LogPollResult) error {
	// A served discovery run carries these facts in discovery.run.completed;
	// its projector owns the durable checkpoint/health write (AN-2). The
	// unbounded constructor preserves the small library compatibility seam.
	if !p.projectResults {
		return nil
	}
	status := store.CTPollSucceeded
	if result.Status == LogPollFailed {
		status = store.CTPollFailed
	}
	return p.store.SaveCTLogPollResult(ctx, tenantID, result.URL, result.Checkpoint, status, result.Error)
}
