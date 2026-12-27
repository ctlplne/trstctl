// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// The kinds of row in workload_identities.
const (
	WorkloadRowIdentity = "identity"
	WorkloadRowHold     = "hold"
	WorkloadRowHost     = "host"
)

// MaxWorkloadSerials bounds the unexpired certificates of one identity on one
// host. Issuance refuses past it, so every certificate on record can be revoked.
const MaxWorkloadSerials = 64

// WorkloadSerial is one certificate that has not expired.
type WorkloadSerial struct {
	Serial   string    `json:"serial"`
	NotAfter time.Time `json:"not_after"`
}

// WorkloadIdentity is one row of workload_identities.
type WorkloadIdentity struct {
	Kind, SPIFFEID, Host string
	Serials              []WorkloadSerial
	Held                 bool
	EntryDigest          string
	UpdatedBy, Reason    string
	FirstIssuedAt        *time.Time
	UpdatedAt            time.Time
}

// Live returns the certificates that are still good at now.
func (w WorkloadIdentity) Live(now time.Time) []WorkloadSerial {
	return slices.DeleteFunc(slices.Clone(w.Serials), func(s WorkloadSerial) bool { return !s.NotAfter.After(now) })
}

const workloadColumns = `kind, spiffe_id, host, serials, held, entry_digest, updated_by, reason, first_issued_at, updated_at`

func scanWorkloadIdentity(row pgx.Row) (WorkloadIdentity, error) {
	var w WorkloadIdentity
	var serials []byte
	if err := row.Scan(&w.Kind, &w.SPIFFEID, &w.Host, &serials, &w.Held, &w.EntryDigest, &w.UpdatedBy, &w.Reason, &w.FirstIssuedAt, &w.UpdatedAt); err != nil {
		return w, err
	}
	if err := json.Unmarshal(serials, &w.Serials); err != nil {
		return w, fmt.Errorf("store: decode workload serials: %w", err)
	}
	return w, nil
}

// ListWorkloadIdentities returns the tenant's identity, hold and host rows.
func (s *Store) ListWorkloadIdentities(ctx context.Context, tenantID string) ([]WorkloadIdentity, error) {
	var out []WorkloadIdentity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+workloadColumns+` FROM workload_identities
			WHERE tenant_id = $1 ORDER BY kind, spiffe_id, host LIMIT 10000`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w, err := scanWorkloadIdentity(rows)
			if err != nil {
				return err
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

// WorkloadRowsOfIdentity returns the rows about one identity: its identity rows,
// its hold, and the rows of the hosts that serve it. It reads by identity, so that no
// number of other identities can push these out of the answer.
func (s *Store) WorkloadRowsOfIdentity(ctx context.Context, tenantID, spiffeID string) ([]WorkloadIdentity, error) {
	var out []WorkloadIdentity
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+workloadColumns+` FROM workload_identities
			WHERE tenant_id = $1 AND (spiffe_id = $2 OR (kind = 'host' AND host IN
			      (SELECT host FROM workload_identities WHERE tenant_id = $1 AND kind = 'identity' AND spiffe_id = $2)))
			ORDER BY kind, spiffe_id, host`, tenantID, spiffeID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadIdentity, error) { return scanWorkloadIdentity(row) })
		return err
	})
	return out, err
}

// lockWorkloadIdentityTx orders what records a certificate of an identity and what
// revokes the identity, so that neither can miss what the other has not committed yet.
func lockWorkloadIdentityTx(ctx context.Context, tx pgx.Tx, tenantID, spiffeID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "workload-identity:"+tenantID+":"+spiffeID)
	return err
}

// GetWorkloadRow reads one row and whether it exists.
func (s *Store) GetWorkloadRow(ctx context.Context, tenantID, kind, spiffeID, host string) (WorkloadIdentity, bool, error) {
	var out WorkloadIdentity
	found := false
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, found, err = getWorkloadRowTx(ctx, tx, tenantID, kind, spiffeID, host)
		return err
	})
	return out, found, err
}

func getWorkloadRowTx(ctx context.Context, tx pgx.Tx, tenantID, kind, spiffeID, host string) (WorkloadIdentity, bool, error) {
	w, err := scanWorkloadIdentity(tx.QueryRow(ctx, `SELECT `+workloadColumns+` FROM workload_identities
		WHERE tenant_id = $1 AND kind = $2 AND spiffe_id = $3 AND host = $4 FOR UPDATE`, tenantID, kind, spiffeID, host))
	if IsNotFound(err) {
		return WorkloadIdentity{}, false, nil
	}
	return w, err == nil, err
}

// WorkloadSerialIssued reports when the identity record that holds serial began.
func (s *Store) WorkloadSerialIssued(ctx context.Context, tenantID, serial string) (time.Time, bool, error) {
	match, err := json.Marshal([]map[string]string{{"serial": serial}})
	if err != nil {
		return time.Time{}, false, err
	}
	var at time.Time
	found := false
	err = s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT coalesce(first_issued_at, updated_at) FROM workload_identities
			WHERE tenant_id = $1 AND kind = 'identity' AND serials @> $2::jsonb LIMIT 1`, tenantID, match).Scan(&at)
		if IsNotFound(err) {
			return nil
		}
		found = err == nil
		return err
	})
	return at, found, err
}

func putWorkloadRowTx(ctx context.Context, tx pgx.Tx, tenantID string, w WorkloadIdentity, sequence uint64) error {
	if w.Serials == nil {
		w.Serials = []WorkloadSerial{}
	}
	serials, err := json.Marshal(w.Serials)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO workload_identities (tenant_id, `+workloadColumns+`, event_sequence)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (tenant_id, kind, spiffe_id, host) DO UPDATE SET serials = EXCLUDED.serials, held = EXCLUDED.held,
			entry_digest = EXCLUDED.entry_digest, updated_by = EXCLUDED.updated_by, reason = EXCLUDED.reason,
			first_issued_at = coalesce(workload_identities.first_issued_at, EXCLUDED.first_issued_at),
			updated_at = EXCLUDED.updated_at, event_sequence = EXCLUDED.event_sequence
		WHERE workload_identities.event_sequence < EXCLUDED.event_sequence`,
		tenantID, w.Kind, w.SPIFFEID, w.Host, serials, w.Held, w.EntryDigest, w.UpdatedBy, w.Reason, w.FirstIssuedAt, w.UpdatedAt.UTC(), int64(sequence)) // #nosec G115 -- stream sequences stay far below MaxInt64 (CWE-190)
	return err
}

// RecordWorkloadIssuedTx projects one issued certificate onto its identity row.
// A certificate signed while the identity was being held goes straight onto the
// revocation list of the CA.
func (s *Store) RecordWorkloadIssuedTx(ctx context.Context, tx pgx.Tx, tenantID, caID, spiffeID, host, entryDigest string,
	issued WorkloadSerial, at time.Time, sequence uint64,
) error {
	if err := lockWorkloadIdentityTx(ctx, tx, tenantID, spiffeID); err != nil {
		return err
	}
	row, _, err := getWorkloadRowTx(ctx, tx, tenantID, WorkloadRowIdentity, spiffeID, host)
	if err != nil {
		return err
	}
	live := slices.DeleteFunc(row.Live(at), func(w WorkloadSerial) bool { return w.Serial == issued.Serial })
	live = append([]WorkloadSerial{issued}, live...)
	// Requests side by side can pass the bound together; each stays on record.
	live = live[:min(len(live), 2*MaxWorkloadSerials)]
	first := at
	if err := putWorkloadRowTx(ctx, tx, tenantID, WorkloadIdentity{Kind: WorkloadRowIdentity, SPIFFEID: spiffeID, Host: host,
		Serials: live, EntryDigest: entryDigest, FirstIssuedAt: &first, UpdatedAt: at}, sequence); err != nil {
		return err
	}
	hold, found, err := getWorkloadRowTx(ctx, tx, tenantID, WorkloadRowHold, spiffeID, "")
	if err != nil || !found || !hold.Held {
		return err
	}
	return s.RevokeIssuedCertTx(ctx, tx, tenantID, caID, issued.Serial, 0, at)
}

// RevokeWorkloadIdentityTx puts certificates on the revocation list and holds
// the identity until a release. With no serial number it is the whole identity:
// every certificate that is live on any host of it goes onto the list, also one
// that was handed out while the person decided.
func (s *Store) RevokeWorkloadIdentityTx(ctx context.Context, tx pgx.Tx, tenantID, caID, spiffeID string, serials []string,
	reasonCode int, by, reason string, at time.Time, sequence uint64,
) error {
	if err := lockWorkloadIdentityTx(ctx, tx, tenantID, spiffeID); err != nil {
		return err
	}
	if len(serials) == 0 {
		live, err := liveWorkloadSerialsTx(ctx, tx, tenantID, spiffeID, at)
		if err != nil {
			return err
		}
		serials = live
	}
	for _, serial := range serials {
		if err := s.RevokeIssuedCertTx(ctx, tx, tenantID, caID, serial, reasonCode, at); err != nil {
			return err
		}
	}
	return putWorkloadRowTx(ctx, tx, tenantID, WorkloadIdentity{Kind: WorkloadRowHold, SPIFFEID: spiffeID, Held: true,
		UpdatedBy: by, Reason: reason, UpdatedAt: at}, sequence)
}

func liveWorkloadSerialsTx(ctx context.Context, tx pgx.Tx, tenantID, spiffeID string, at time.Time) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT `+workloadColumns+` FROM workload_identities
		WHERE tenant_id = $1 AND kind = 'identity' AND spiffe_id = $2 ORDER BY host FOR UPDATE`, tenantID, spiffeID)
	if err != nil {
		return nil, err
	}
	identities, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadIdentity, error) { return scanWorkloadIdentity(row) })
	if err != nil {
		return nil, err
	}
	var out []string
	for _, identity := range identities {
		for _, serial := range identity.Live(at) {
			out = append(out, serial.Serial)
		}
	}
	return out, nil
}

// ReleaseWorkloadIdentityTx lets a held identity get certificates again. The
// row stays: its time tells host agents that something changed.
func (s *Store) ReleaseWorkloadIdentityTx(ctx context.Context, tx pgx.Tx, tenantID, spiffeID, by, reason string, at time.Time, sequence uint64) error {
	return putWorkloadRowTx(ctx, tx, tenantID, WorkloadIdentity{Kind: WorkloadRowHold, SPIFFEID: spiffeID,
		UpdatedBy: by, Reason: reason, UpdatedAt: at}, sequence)
}

// RecordWorkloadHostSyncedTx projects which entries a host agent has taken.
func (s *Store) RecordWorkloadHostSyncedTx(ctx context.Context, tx pgx.Tx, tenantID, host, digest string, at time.Time, sequence uint64) error {
	return putWorkloadRowTx(ctx, tx, tenantID, WorkloadIdentity{Kind: WorkloadRowHost, Host: host, EntryDigest: digest, UpdatedAt: at}, sequence)
}
