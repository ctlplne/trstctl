// SPDX-License-Identifier: BUSL-1.1

// Package estate joins several independent installations of trstctl.
//
// The register of installations is the part that other features build on. An
// installation joins by consent of both sides. Its administrators agree what
// goes out, to which center and until when, and can end that at any moment; the
// agreement gives a card with the installation's public signing keys. The center
// registers that card with a name and a business unit. From then on a document
// from the installation counts only when Installation.Verify accepts it. Nothing
// flows from a center back into an installation.
//
// On top of the register, the package consolidates each installation's free
// CBOM into one picture.
package estate

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/store"
)

// The columns that name a person, so that erasing one reaches them: a reader, who
// decided, and what an inventory says about owners and certificates.
func init() {
	// The access keys that a center holds are in no event, so a backup carries them.
	backup.RegisterStateTables("estate_credentials")
	store.RegisterPersonColumns(
		[]string{"estate_decisions.decided_by", "estate_shares.reader", "estate_shares.agreed_by", "estate_fetches.reader", "estate_viewers.subject"},
		[]string{"estate_decisions.reason", "estate_decisions.value", "estate_facts.name", "estate_facts.owner", "estate_facts.subject"})
}

//go:embed migrations/*.sql
var migrations embed.FS

// MigrationsFS returns the package's tables.
func MigrationsFS() fs.FS { return migrations }

// How an installation's data reaches the center.
const (
	MethodNetwork = "network"
	MethodFile    = "file"
)

// ErrNotFound is an installation or agreement that the tenant does not have.
var ErrNotFound = errors.New("estate: not found")

// Installation is one registered installation.
type Installation struct {
	ID           string
	Name         string
	BusinessUnit string
	Method       string
	URL          string
	ShareID      string
	Center       string
	PublicJWKS   json.RawMessage
	Data         []string
	Interval     time.Duration
	CAPEM        string
	Egress       []string
	RegisteredAt time.Time
	RemovedAt    *time.Time
	// TakenAt is when the installation made the data the center holds, by the
	// installation's own clock; ReceivedAt is when it arrived, by the center's.
	TakenAt          *time.Time
	ReceivedAt       *time.Time
	Digest           string
	Missing          []string
	LastAttemptAt    *time.Time
	LastError        string
	NextCollectAt    *time.Time
	ScheduleEnabled  bool
	scheduleSequence int64
	collectOnce      bool
	Items            int
}

// Verify returns the document that signed carries, when one of the
// installation's registered keys signed it as this kind of artifact.
func (i Installation) Verify(signed, artifact string) ([]byte, error) {
	keys, err := jose.ParseJWKSet(i.PublicJWKS)
	if err != nil {
		return nil, err
	}
	return keys.VerifyArtifact(signed, artifact)
}

// Register reads the installations of a tenant.
type Register struct{ Store *store.Store }

const installationColumns = `installation_id, name, business_unit, method, url, share_id, center, public_jwks, data,
	interval_minutes, ca_pem, private_egress, registered_at, removed_at, taken_at, received_at, digest, missing,
	last_attempt_at, last_error, CASE WHEN schedule_enabled OR collect_once THEN next_collect_at END,
	schedule_enabled, schedule_sequence, collect_once,
	(SELECT count(*) FROM estate_facts f WHERE f.tenant_id = i.tenant_id AND f.installation_id = i.installation_id)`

func scanInstallation(row pgx.Row) (Installation, error) {
	var i Installation
	var jwks string
	var minutes int
	err := row.Scan(&i.ID, &i.Name, &i.BusinessUnit, &i.Method, &i.URL, &i.ShareID, &i.Center, &jwks, &i.Data,
		&minutes, &i.CAPEM, &i.Egress, &i.RegisteredAt, &i.RemovedAt, &i.TakenAt, &i.ReceivedAt, &i.Digest, &i.Missing,
		&i.LastAttemptAt, &i.LastError, &i.NextCollectAt, &i.ScheduleEnabled, &i.scheduleSequence, &i.collectOnce, &i.Items)
	i.PublicJWKS, i.Interval = json.RawMessage(jwks), time.Duration(minutes)*time.Minute
	return i, err
}

// Installations lists the tenant's installations that were not removed, by name.
func (r Register) Installations(ctx context.Context, tenantID string) ([]Installation, error) {
	out := []Installation{}
	err := r.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+installationColumns+` FROM estate_installations i
			WHERE tenant_id = $1 AND removed_at IS NULL ORDER BY name, installation_id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			i, err := scanInstallation(rows)
			if err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	return out, err
}

// Installation returns one installation that was not removed.
func (r Register) Installation(ctx context.Context, tenantID, id string) (Installation, error) {
	all, err := r.Installations(ctx, tenantID)
	for _, i := range all {
		if i.ID == id {
			return i, nil
		}
	}
	if err == nil {
		err = ErrNotFound
	}
	return Installation{}, err
}

// Fingerprint is a short form of an installation's public signing keys, for two
// people to compare by phone or another way. It does not depend on how the set
// is written. It is empty when the set holds no key.
func Fingerprint(jwks []byte) string {
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			N   string `json:"n"`
			E   string `json:"e"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwks, &set); err != nil || len(set.Keys) == 0 {
		return ""
	}
	keys := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		keys = append(keys, strings.Join([]string{k.Kty, k.Crv, k.N, k.E, k.X, k.Y}, "|"))
	}
	sort.Strings(keys)
	digest := strings.ToUpper(crypto.SHA256Hex([]byte(strings.Join(keys, "\n"))))
	return digest[:4] + "-" + digest[4:8] + "-" + digest[8:12] + "-" + digest[12:16]
}

// KeyFingerprint is the fingerprint of the keys registered for the installation.
func (i Installation) KeyFingerprint() string { return Fingerprint(i.PublicJWKS) }
