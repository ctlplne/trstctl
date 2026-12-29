// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/cmdbexport"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// maxCertificates bounds what one instance can follow. A larger organization
// narrows the scope or waits for a release that pages through it.
const maxCertificates = 20000

// certificate is what the choice of records reads about one certificate.
type certificate struct {
	id, fingerprint, subject, issuer, status, source, ownerID, location, issuanceKey string
	replaces                                                                         string
	sans                                                                             []string
	created                                                                          time.Time
	revoked                                                                          *time.Time
}

// wanted is what one configuration item should say now.
type wanted struct {
	ItemID, CertificateID, Fingerprint, Name string
	// Status is the certificate's lifecycle state: active, revoked or superseded.
	Status, Location string
	// Lineage are the fingerprints of the certificate and everything it
	// replaced or was replaced by.
	Lineage     []string
	Predecessor string
	Changed     time.Time
	Digest      string
}

type estate struct {
	certificates map[string]certificate
	// deployed and restored are the latest confirmed delivery and rollback of a fingerprint.
	deployed, restored map[string]time.Time
	retired            map[string]time.Time
}

func (r Reader) estate(ctx context.Context, tenantID string) (estate, error) {
	e := estate{certificates: map[string]certificate{}, deployed: map[string]time.Time{}, restored: map[string]time.Time{}, retired: map[string]time.Time{}}
	err := r.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, fingerprint, subject, issuer, status, source, coalesce(owner_id::text, ''),
				deployment_location, issuance_idempotency_key, coalesce(replaces_id::text, ''), sans, created_at, revoked_at
			FROM certificates WHERE tenant_id = $1 ORDER BY created_at DESC, id LIMIT $2`, tenantID, maxCertificates+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c certificate
			if err := rows.Scan(&c.id, &c.fingerprint, &c.subject, &c.issuer, &c.status, &c.source, &c.ownerID,
				&c.location, &c.issuanceKey, &c.replaces, &c.sans, &c.created, &c.revoked); err != nil {
				return err
			}
			e.certificates[c.id] = c
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(e.certificates) > maxCertificates {
			return refuse("This organization holds more than %d certificates. One instance cannot follow that many yet.", maxCertificates)
		}
		if err := times(ctx, tx, e.deployed, `SELECT fingerprint, max(updated_at) FROM connector_delivery_receipts
			WHERE tenant_id = $1 AND destination = 'connector.deploy' AND status IN ('delivered', 'verified') GROUP BY fingerprint`, tenantID); err != nil {
			return err
		}
		if err := times(ctx, tx, e.restored, `SELECT fingerprint, max(updated_at) FROM connector_delivery_receipts
			WHERE tenant_id = $1 AND destination = 'connector.rollback' AND status = 'rolled_back' GROUP BY fingerprint`, tenantID); err != nil {
			return err
		}
		// A certificate is retired when the identity that it was issued or
		// delivered for is retired.
		return times(ctx, tx, e.retired, `WITH bound AS (
				SELECT r.fingerprint, r.identity_id FROM connector_delivery_receipts r WHERE r.tenant_id = $1 AND r.identity_id IS NOT NULL
				UNION
				SELECT c.fingerprint, t.identity_id FROM identity_transitions t JOIN certificates c ON c.tenant_id = $1
					AND c.issuance_idempotency_key = CASE t.event_type WHEN 'identity.issued' THEN 'issue:transition:' ELSE 'renew:transition:' END || t.idempotency_key
				WHERE t.tenant_id = $1 AND t.event_type IN ('identity.issued', 'identity.renewing')
			)
			SELECT b.fingerprint, max(t.occurred_at) FROM bound b
			JOIN identities i ON i.tenant_id = $1 AND i.id = b.identity_id AND i.status = 'retired'
			JOIN identity_transitions t ON t.tenant_id = $1 AND t.identity_id = i.id AND t.to_state = 'retired'
			GROUP BY b.fingerprint`, tenantID)
	})
	return e, err
}

func times(ctx context.Context, tx pgx.Tx, into map[string]time.Time, query, tenantID string) error {
	rows, err := tx.Query(ctx, query, tenantID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var at time.Time
		if err := rows.Scan(&key, &at); err != nil {
			return err
		}
		into[key] = at
	}
	return rows.Err()
}

// lineages groups each certificate with those it replaced, oldest first, keyed
// by the oldest one's ID.
func (e estate) lineages() map[string][]certificate {
	out := map[string][]certificate{}
	for _, c := range e.certificates {
		root, seen := c, map[string]bool{c.id: true}
		for root.replaces != "" && !seen[root.replaces] {
			older, ok := e.certificates[root.replaces]
			if !ok {
				break
			}
			root, seen[older.id] = older, true
		}
		out[root.id] = append(out[root.id], c)
	}
	for _, members := range out {
		sort.Slice(members, func(i, j int) bool {
			if members[i].created.Equal(members[j].created) {
				return members[i].id < members[j].id
			}
			return members[i].created.Before(members[j].created)
		})
	}
	return out
}

// head is the certificate of a lineage that is current: the newest one, unless
// a later rollback put an earlier one back into service.
func (e estate) head(members []certificate) (certificate, bool) {
	tip := members[len(members)-1]
	best, at := tip, time.Time{}
	for _, m := range members[:len(members)-1] {
		if r, ok := e.restored[m.fingerprint]; ok && r.After(tip.created) && r.After(at) {
			best, at = m, r
		}
	}
	if best.id == tip.id {
		return tip, false
	}
	for _, m := range members {
		if m.id != best.id && e.deployed[m.fingerprint].After(at) {
			return tip, false
		}
	}
	return best, true
}

// desired says what every record of an instance should say now. known are the
// items that already have a record: they stay followed when the scope or the
// certificate's state would no longer create them.
func (s Settings) desired(e estate, known map[string]bool) []wanted {
	digest := s.digest()
	var out []wanted
	for root, members := range e.lineages() {
		head, restored := e.head(members)
		lineage := make([]string, 0, len(members))
		for _, m := range members {
			lineage = append(lineage, m.fingerprint)
		}
		targets := []certificate{head}
		if s.Mode == ModeLink {
			targets = members
		}
		for _, c := range targets {
			itemID := root
			if s.Mode == ModeLink {
				itemID = c.id
			}
			status, changed := c.status, c.created
			if c.id == head.id && restored {
				status, changed = "active", e.restored[c.fingerprint]
			} else if s.Mode == ModeLink && c.id != head.id && status == "active" {
				status = "superseded"
			}
			if c.revoked != nil {
				status, changed = "revoked", latest(changed, *c.revoked)
			}
			if at, ok := e.retired[c.fingerprint]; ok {
				status, changed = "superseded", latest(changed, at)
			}
			if status != "active" && status != "revoked" && status != "superseded" {
				continue
			}
			// Nothing is created for a certificate that had ended before anybody followed it.
			if !known[itemID] && (status == "superseded" || !s.Scope.holds(c)) {
				continue
			}
			w := wanted{ItemID: itemID, CertificateID: c.id, Fingerprint: c.fingerprint, Name: c.subject,
				Status: status, Location: c.location, Lineage: lineage, Changed: changed}
			if s.Mode == ModeLink {
				w.Lineage, w.Predecessor = []string{c.fingerprint}, c.replaces
			}
			w.Digest = crypto.SHA256Hex([]byte(strings.Join([]string{digest, c.id, status, c.location}, "\x00")))
			out = append(out, w)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Changed.Equal(out[j].Changed) {
			return out[i].ItemID < out[j].ItemID
		}
		return out[i].Changed.Before(out[j].Changed)
	})
	return out
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (s Scope) holds(c certificate) bool {
	if !s.IncludeImported && c.source != "issued" && c.issuanceKey == "" {
		return false
	}
	if len(s.OwnerIDs) > 0 && !slices.Contains(s.OwnerIDs, c.ownerID) {
		return false
	}
	if s.IssuerContains != "" && !strings.Contains(strings.ToLower(c.issuer), strings.ToLower(s.IssuerContains)) {
		return false
	}
	if len(s.NameSuffixes) == 0 {
		return true
	}
	for _, name := range c.sans {
		for _, suffix := range s.NameSuffixes {
			if strings.HasSuffix(strings.ToLower(name), strings.ToLower(suffix)) {
				return true
			}
		}
	}
	return false
}

// columns are the values that trstctl would write for a certificate, by column.
func (r Reader) columns(ctx context.Context, tenantID string, s Settings, w wanted) (map[string]string, error) {
	cert, err := r.Store.GetCertificate(ctx, tenantID, w.CertificateID)
	if err != nil {
		return nil, err
	}
	material := cert.CertificateDER
	if len(material) == 0 {
		material = cert.CertificatePEM
	}
	info, err := certinfo.Inspect(material)
	if len(material) == 0 || err != nil || info.SHA256Fingerprint != w.Fingerprint {
		return nil, refuse("trstctl holds no certificate file for this one. Import or recover it, then try again.")
	}
	request, err := cmdbexport.Payload(tenantID, s.Source, info, w.Status, time.Now().UTC())
	if err != nil {
		return nil, refuse("This certificate cannot be written: %v.", err)
	}
	have := request.Items[0].Values
	have["deployment_location"] = w.Location
	out := map[string]string{}
	for _, f := range s.Fields {
		if f.Ownership == OwnerTrstctl {
			out[f.Column] = have[f.Value]
		}
	}
	return out, nil
}
