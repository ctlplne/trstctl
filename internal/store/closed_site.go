// SPDX-License-Identifier: BUSL-1.1

package store

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// A site is closed when its identity is retired. Nothing is left to do about it, so what was
// open about it, its certificates and its destination ends with it. The history stays. All of
// this is read from the records as they are, so a replayed history reads the same.

// ClosedSiteNotification is the delivery class of a notice that was not sent because its site
// was taken out of service before it went out.
const ClosedSiteNotification = "notification_site_closed"

// siteWarningDestinations are the notices that ask somebody to look after one site. A notice
// about a fact, such as a revocation after a key compromise, is not among them.
var siteWarningDestinations = map[string]bool{
	"notification.expiry": true, "notification.expiry_owner": true, "notification.renewal_failure": true,
	"notification.renewal_recovered": true, "notification.verification": true,
}

type siteNoticeSubject struct {
	CertificateID string `json:"certificate_id"`
	IdentityID    string `json:"identity_id"`
	Address       string `json:"endpoint_address"`
	Vantage       string `json:"vantage"`
}

// ClosedSiteCertificatesTx returns which of the certificates belong to sites that are all closed.
// A certificate that one identity in service still has, or that no identity has, is not among them.
// Neither is an active one that a scan reads at an address: it is in service, whoever retired its
// site, and somebody has to hear that it ends. A handed-over site is the exception to that:
// somebody else looks after it now, so its certificate stays quiet wherever it is read.
func (s *Store) ClosedSiteCertificatesTx(ctx context.Context, tx pgx.Tx, tenantID string, certificateIDs []string) (map[string]bool, error) {
	closed := map[string]bool{}
	for start := 0; start < len(certificateIDs); start += maxCertificatePage {
		page := certificateIDs[start:min(start+maxCertificatePage, len(certificateIDs))]
		bindings, err := s.CertificateIdentityBindingsTx(ctx, tx, tenantID, page)
		if err != nil {
			return nil, err
		}
		// A certificate that somebody claimed for an identity has that identity too.
		rows, err := tx.Query(ctx, `SELECT DISTINCT c.id::text, f.managed_identity_id::text FROM certificates c
			  JOIN discovery_findings f ON f.tenant_id = c.tenant_id AND f.fingerprint = c.fingerprint
			 WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[]) AND c.fingerprint <> '' AND f.managed_identity_id IS NOT NULL`, tenantID, page)
		if err != nil {
			return nil, err
		}
		var certificate, identity string
		if _, err := pgx.ForEachRow(rows, []any{&certificate, &identity}, func() error {
			bindings[certificate] = append(bindings[certificate], identity)
			return nil
		}); err != nil {
			return nil, err
		}
		served, err := certificatesAtAddressesTx(ctx, tx, tenantID, page)
		if err != nil {
			return nil, err
		}
		var identities []string
		for _, bound := range bindings {
			identities = append(identities, bound...)
		}
		retired, err := retiredIdentitiesTx(ctx, tx, tenantID, identities)
		if err != nil {
			return nil, err
		}
		handedOver, err := handedOverIdentitiesTx(ctx, tx, tenantID, identities)
		if err != nil {
			return nil, err
		}
		for _, id := range served {
			if !slices.ContainsFunc(bindings[id], func(identity string) bool { return handedOver[identity] }) {
				delete(bindings, id)
			}
		}
		for id, bound := range bindings {
			open := false
			for _, identity := range bound {
				open = open || !retired[identity]
			}
			closed[id] = !open && len(bound) > 0
		}
	}
	return closed, nil
}

// ClosedSiteFingerprints is ClosedSiteCertificatesTx for certificates named by fingerprint, as a
// scan names what it finds.
func (s *Store) ClosedSiteFingerprints(ctx context.Context, tenantID string, fingerprints []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(fingerprints) == 0 {
		return out, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text, lower(fingerprint) FROM certificates
			 WHERE tenant_id = $1 AND fingerprint = ANY($2::text[])`, tenantID, fingerprints)
		if err != nil {
			return err
		}
		byID := map[string]string{}
		var ids []string
		var id, fingerprint string
		if _, err := pgx.ForEachRow(rows, []any{&id, &fingerprint}, func() error {
			byID[id], ids = fingerprint, append(ids, id)
			return nil
		}); err != nil {
			return err
		}
		closed, err := s.ClosedSiteCertificatesTx(ctx, tx, tenantID, ids)
		for id, isClosed := range closed {
			if isClosed {
				out[byID[id]] = true
			}
		}
		return err
	})
	return out, err
}

// certificatesAtAddressesTx returns the active certificates that a network scan read at an address.
// One that no address and no file shows any more is not active.
func certificatesAtAddressesTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT c.id::text FROM certificates c
		  JOIN discovery_findings f ON f.tenant_id = c.tenant_id AND f.fingerprint = c.fingerprint
		 WHERE c.tenant_id = $1 AND c.id = ANY($2::uuid[]) AND c.fingerprint <> '' AND c.status = 'active'
		   AND `+addressReadSQL("f"), tenantID, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func handedOverIdentitiesTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM identities
		 WHERE tenant_id = $1 AND id::text = ANY($2::text[]) AND status = 'handed_over'`, tenantID, ids)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := make(map[string]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, err
}

func retiredIdentitiesTx(ctx context.Context, tx pgx.Tx, tenantID string, ids []string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT id::text FROM identities
		 WHERE tenant_id = $1 AND id::text = ANY($2::text[]) AND status IN ('retired','handed_over')`, tenantID, ids)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	out := make(map[string]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, err
}

// closedEndpointsTx returns which address and vantage pairs were only ever checked for
// destinations whose identities are all retired. An address that a site in service is checked at
// too, such as the loopback address of another host, is not claimed.
func closedEndpointsTx(ctx context.Context, tx pgx.Tx, tenantID string, addresses, vantages []string) (map[[2]string]bool, error) {
	rows, err := tx.Query(ctx, `WITH closed AS MATERIALIZED (
		  SELECT attributes->>'deployment_target_id' AS endpoint_id FROM identities
		   WHERE tenant_id = $1 AND coalesce(attributes->>'deployment_target_id', '') <> ''
		   GROUP BY 1 HAVING bool_and(status IN ('retired','handed_over'))
		)
		SELECT v.address, v.vantage FROM endpoint_verifications v
		  JOIN unnest($2::text[], $3::text[]) AS asked(address, vantage) ON asked.address = v.address AND asked.vantage = v.vantage
		 WHERE v.tenant_id = $1
		 GROUP BY 1, 2 HAVING bool_and(v.endpoint_id IN (SELECT endpoint_id FROM closed))`, tenantID, addresses, vantages)
	if err != nil {
		return nil, err
	}
	out := map[[2]string]bool{}
	var address, vantage string
	_, err = pgx.ForEachRow(rows, []any{&address, &vantage}, func() error {
		out[[2]string{address, vantage}] = true
		return nil
	})
	return out, err
}

// closedSiteNoticesTx says for each warning whether the site that it is about is closed.
func (s *Store) closedSiteNoticesTx(ctx context.Context, tx pgx.Tx, tenantID string, subjects []siteNoticeSubject) ([]bool, error) {
	var certificates, identities, addresses, vantages []string
	for _, subject := range subjects {
		switch {
		case subject.CertificateID != "":
			certificates = append(certificates, subject.CertificateID)
		case subject.IdentityID != "":
			identities = append(identities, subject.IdentityID)
		case subject.Address != "":
			addresses, vantages = append(addresses, subject.Address), append(vantages, subject.Vantage)
		}
	}
	var closedCertificates, retired map[string]bool
	var endpoints map[[2]string]bool
	var err error
	if len(certificates) > 0 {
		if closedCertificates, err = s.ClosedSiteCertificatesTx(ctx, tx, tenantID, certificates); err != nil {
			return nil, err
		}
	}
	if len(identities) > 0 {
		if retired, err = retiredIdentitiesTx(ctx, tx, tenantID, identities); err != nil {
			return nil, err
		}
	}
	if len(addresses) > 0 {
		if endpoints, err = closedEndpointsTx(ctx, tx, tenantID, addresses, vantages); err != nil {
			return nil, err
		}
	}
	out := make([]bool, len(subjects))
	for i, subject := range subjects {
		switch {
		case subject.CertificateID != "":
			out[i] = closedCertificates[subject.CertificateID]
		case subject.IdentityID != "":
			out[i] = retired[subject.IdentityID]
		default:
			out[i] = endpoints[[2]string{subject.Address, subject.Vantage}]
		}
	}
	return out, nil
}

// noticeSubject reads what a warning is about. A test or another kind of notice is about no
// site; so is a payload that names a certificate or identity in another form than an ID.
func noticeSubject(destination string, payload []byte) siteNoticeSubject {
	var notice struct {
		siteNoticeSubject
		Kind string `json:"kind"`
	}
	if !siteWarningDestinations[destination] || json.Unmarshal(payload, &notice) != nil {
		return siteNoticeSubject{}
	}
	subject := notice.siteNoticeSubject
	if !isUUIDText(subject.CertificateID) {
		subject.CertificateID = ""
	}
	if !isUUIDText(subject.IdentityID) {
		subject.IdentityID = ""
	}
	// A renewal names the certificate as evidence of the last installation.
	// It asks about this identity alone, even when another site uses that same
	// certificate. Expiry and CA replacement notices concern every binding.
	if subject.IdentityID != "" && (destination == "notification.renewal_failure" || destination == "notification.renewal_recovered") {
		switch notice.Kind {
		case "identity.renewal_failed", "identity.renewal_recovered", "identity.delivery_failed":
			return siteNoticeSubject{IdentityID: subject.IdentityID}
		}
	}
	subject.Address = strings.TrimSpace(subject.Address)
	return subject
}

// markClosedSitesTx sets SiteClosed on the warnings of closed sites.
func (s *Store) markClosedSitesTx(ctx context.Context, tx pgx.Tx, tenantID string, records []NotificationOutboxRecord) error {
	subjects := make([]siteNoticeSubject, len(records))
	for i, record := range records {
		subjects[i] = noticeSubject(record.Destination, record.Payload)
	}
	closed, err := s.closedSiteNoticesTx(ctx, tx, tenantID, subjects)
	if err != nil {
		return err
	}
	for i := range records {
		records[i].SiteClosed = closed[i]
	}
	return nil
}

// NotificationSiteClosed reports whether a queued warning is about a site that is closed, so
// that nothing more is sent about it.
func (s *Store) NotificationSiteClosed(ctx context.Context, tenantID, destination string, payload []byte) (bool, error) {
	records := []NotificationOutboxRecord{{Destination: destination, Payload: payload}}
	if noticeSubject(destination, payload) == (siteNoticeSubject{}) {
		return false, nil
	}
	err := s.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return s.markClosedSitesTx(ctx, tx, tenantID, records)
	})
	return records[0].SiteClosed, err
}
