// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/license"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// MigrationsFS returns the Provider plane's own tables as a migration source for the core
// store.
func MigrationsFS() fs.FS { return migrationsFS }

// The states of a recorded DNS name.
const (
	dnsNameHeld      = "held"
	dnsNameRequested = "requested"
	dnsNameWithdrawn = "withdrawn"
)

// maxDNSNameRequests bounds the names a customer can have waiting.
const maxDNSNameRequests = 20

// DNSName is one recorded name of a customer.
type DNSName struct {
	TenantID string    `json:"-"`
	Name     string    `json:"name"`
	State    string    `json:"state"`
	SetAt    time.Time `json:"set_at"`
	// Proven reports that the TXT record was there at the last check, since ProofSince.
	Proven     bool       `json:"proven"`
	ProofSince *time.Time `json:"proof_since,omitempty"`
	// UnprovenReason is why a provider permitted the name without the record.
	UnprovenReason string `json:"unproven_reason,omitempty"`
	ProofRecord    string `json:"proof_record"`
	ProofValue     string `json:"proof_value"`
}

// DNSNames are the names a provider recorded for its customers. Core asks it which names the
// built-in CA may certify (tenantnames.Source); the Provider routes change them.
type DNSNames struct {
	store     *corestore.Store
	mutations MutationSink
	license   *license.Manager
	// File and CAID are the settings file's names and the built-in CA.
	File tenantnames.Grants
	CAID string
	// LookupTXT reads a TXT record; nil asks the system's resolver.
	LookupTXT func(ctx context.Context, name string) ([]string, error)
}

var _ tenantnames.Source = (*DNSNames)(nil)

// NewDNSNames reads and records customers' names. mutations may be nil where nothing is
// written; reading goes on whatever the license says, so that a lapsed license never stops a
// renewal that a recorded name allows.
func NewDNSNames(st *corestore.Store, mutations MutationSink, lic *license.Manager, file tenantnames.Grants, caID string) *DNSNames {
	return &DNSNames{store: st, mutations: mutations, license: lic, File: file, CAID: caID}
}

func (d *DNSNames) list(ctx context.Context, tenantID string) ([]DNSName, error) {
	if d.store == nil {
		return nil, errors.New("provider: no database to read DNS names from")
	}
	out := []DNSName{}
	err := d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT name, state, set_at, proven, proof_since, unproven_reason FROM provider_dns_names WHERE tenant_id = $1 ORDER BY name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			n := DNSName{TenantID: tenantID}
			if err := rows.Scan(&n.Name, &n.State, &n.SetAt, &n.Proven, &n.ProofSince, &n.UnprovenReason); err != nil {
				return err
			}
			n.ProofRecord, n.ProofValue = proofRecord(tenantID, n.Name)
			out = append(out, n)
		}
		return rows.Err()
	})
	return out, err
}

// DNSNames implements tenantnames.Recorded.
func (d *DNSNames) DNSNames(ctx context.Context, tenantID string) (held, withdrawn []string, err error) {
	names, err := d.list(ctx, tenantID)
	for _, n := range names {
		switch n.State {
		case dnsNameHeld:
			held = append(held, n.Name)
		case dnsNameWithdrawn:
			withdrawn = append(withdrawn, n.Name)
		}
	}
	return held, withdrawn, err
}

// AnyDNSName implements tenantnames.Recorded.
func (d *DNSNames) AnyDNSName(ctx context.Context) (bool, error) {
	if d.store == nil {
		return false, errors.New("provider: no database to read DNS names from")
	}
	any := false
	//trstctl:system-query — cross-tenant by design: returns one boolean, no tenant data, to tell the shared CA whether it is limited to assigned names.
	err := d.store.SystemPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM provider_dns_names WHERE state <> 'requested')`).Scan(&any)
	return any, err
}

// conflict refuses a name that is, covers or lies below a name of another tenant.
func (d *DNSNames) conflict(ctx context.Context, tenantID, name string) error {
	for other, suffixes := range d.File {
		if other != tenantID && slices.ContainsFunc(suffixes, func(s string) bool { return tenantnames.Overlaps(s, name) }) {
			return dnsNameConflict{other: other, fromFile: true}
		}
	}
	//trstctl:system-query — cross-tenant by design: two customers never hold overlapping names on the shared CA; the other's ID reaches only an operator who may read that customer.
	rows, err := d.store.SystemPool().Query(ctx, `SELECT tenant_id::text, name FROM provider_dns_names WHERE state = 'held'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var other, held string
		if err := rows.Scan(&other, &held); err != nil {
			return err
		}
		if other != tenantID && tenantnames.Overlaps(held, name) {
			return dnsNameConflict{other: other}
		}
	}
	return rows.Err()
}

type dnsNameConflict struct {
	other    string
	fromFile bool
}

func (c dnsNameConflict) Error() string { return tenantnames.ErrTaken.Error() }

func (c dnsNameConflict) Unwrap() error { return tenantnames.ErrTaken }

// Requests implements tenantnames.Source.
func (d *DNSNames) Requests(ctx context.Context, tenantID string) ([]tenantnames.Request, bool, error) {
	names, err := d.list(ctx, tenantID)
	if err != nil {
		return nil, false, err
	}
	var waiting []tenantnames.Request
	for _, n := range names {
		if n.State == dnsNameRequested {
			waiting = append(waiting, tenantnames.Request{Name: n.Name, At: n.SetAt.UTC()})
		}
	}
	canAsk, err := d.canAsk(ctx, tenantID)
	return waiting, canAsk, err
}

func (d *DNSNames) canAsk(ctx context.Context, tenantID string) (bool, error) {
	if d.mutations == nil || d.license == nil || d.license.Mode(license.FeatureProviderPlane) != license.ModeEnabled {
		return false, nil
	}
	return d.store.ProviderCustomer(ctx, tenantID)
}

// Ask implements tenantnames.Source: the customer's request, in its own history.
func (d *DNSNames) Ask(ctx context.Context, tenantID, name, by, idempotencyKey string) error {
	ok, err := d.canAsk(ctx, tenantID)
	if err != nil {
		return err
	}
	if !ok {
		return tenantnames.ErrNothingToAsk
	}
	proven, lookupErr := d.proven(ctx, tenantID, name)
	return d.ordered(ctx, func(ctx context.Context) error {
		names, err := d.list(ctx, tenantID)
		if err != nil {
			return err
		}
		waiting := 0
		for _, n := range names {
			switch {
			case n.Name == name && n.State == dnsNameHeld:
				return tenantnames.ErrHeld
			case n.Name == name && n.State == dnsNameRequested:
				return nil
			case n.State == dnsNameRequested:
				waiting++
			}
		}
		if waiting >= maxDNSNameRequests {
			return tenantnames.ErrTooManyRequests
		}
		// The customer's own request needs the proof; only its provider may do without. The
		// proof comes first: whether a name belongs to somebody else is for who runs it.
		if !proven {
			return errors.Join(lookupErr, unproven(tenantID, name))
		}
		if err := d.conflict(ctx, tenantID, name); err != nil {
			return err
		}
		return d.append(ctx, EventDNSNameRequested, tenantID, name, idempotencyKey, AuditEvent{Subject: by})
	})
}

// ordered runs fn while no other Provider change is made on any replica, so that two
// customers cannot receive overlapping names at the same moment.
func (d *DNSNames) ordered(ctx context.Context, fn func(context.Context) error) error {
	if fenced, ok := d.mutations.(interface {
		withMutationFence(context.Context, func(context.Context) error) error
	}); ok {
		return fenced.withMutationFence(ctx, fn)
	}
	return fn(ctx)
}

func (d *DNSNames) append(ctx context.Context, typ, tenantID, name, key string, audit AuditEvent) error {
	return d.appendChange(ctx, typ, tenantID, DNSNameChange{Name: name}, key, audit)
}

func (d *DNSNames) appendChange(ctx context.Context, typ, tenantID string, change DNSNameChange, key string, audit AuditEvent) error {
	now := time.Now().UTC()
	audit.Type, audit.TenantID, audit.Reason, audit.At = typ, tenantID, "name="+change.Name, now
	if change.Reason != "" {
		audit.Reason += " without proof: " + change.Reason
	}
	_, err := d.mutations.Append(ctx, typ+"\x00"+change.Name+"\x00"+key, typ, tenantID,
		AuthorityEvent{DNSName: &change, Audit: audit, EffectiveAt: now})
	return err
}

// applyDNSNameTx projects the three events of a recorded name.
func applyDNSNameTx(ctx context.Context, tx pgx.Tx, typ, tenantID string, change DNSNameChange, at time.Time) error {
	name := change.Name
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, tenantID); err != nil {
		return err
	}
	var err error
	switch typ {
	case EventDNSNamePermitted:
		_, err = tx.Exec(ctx, `INSERT INTO provider_dns_names (tenant_id, name, state, set_at) VALUES ($1, $2, 'held', $3)
			ON CONFLICT (tenant_id, name) DO UPDATE SET state = 'held', set_at = EXCLUDED.set_at`, tenantID, name, at)
		if err == nil {
			_, err = tx.Exec(ctx, `UPDATE provider_dns_names SET proven = $3, proof_since = $4, unproven_reason = $5
				WHERE tenant_id = $1 AND name = $2 AND (proof_since IS NULL OR proven <> $3 OR unproven_reason <> $5)`,
				tenantID, name, change.Proven, at, change.Reason)
		}
	case EventDNSNameRequested:
		_, err = tx.Exec(ctx, `INSERT INTO provider_dns_names (tenant_id, name, state, set_at) VALUES ($1, $2, 'requested', $3)
			ON CONFLICT (tenant_id, name) DO UPDATE SET state = 'requested', set_at = EXCLUDED.set_at
			WHERE provider_dns_names.state <> 'held'`, tenantID, name, at)
	case EventDNSNameProofChecked:
		_, err = tx.Exec(ctx, `UPDATE provider_dns_names SET proven = $3, proof_since = $4
			WHERE tenant_id = $1 AND name = $2 AND (proof_since IS NULL OR proven <> $3)`, tenantID, name, change.Proven, at)
	default:
		// A request is closed; a held name is remembered as taken away.
		if _, err = tx.Exec(ctx, `DELETE FROM provider_dns_names WHERE tenant_id = $1 AND name = $2 AND state = 'requested'`, tenantID, name); err == nil {
			_, err = tx.Exec(ctx, `UPDATE provider_dns_names SET state = 'withdrawn', set_at = $3 WHERE tenant_id = $1 AND name = $2`, tenantID, name, at)
		}
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, providerAuthorityTenant)
	return err
}
