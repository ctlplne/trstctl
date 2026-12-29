// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	trstcrypto "trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const (
	// A control plane that was off longer than this does not announce an end late.
	endedInServiceWindow = 7 * 24 * time.Hour
	endedInServiceNamed  = 5
)

// runEndedInServiceNoticesAt tells each owner which certificates in service ended with no
// warning before: the expiry warnings come before the end, so a control plane that was off
// across it sent none. The first sweep after a start looks back a week; later sweeps look
// only at what ended since the last one.
func (s *Server) runEndedInServiceNoticesAt(ctx context.Context, now time.Time) (int, error) {
	if s.store == nil || s.outbox == nil || s.notifications == nil {
		return 0, nil
	}
	since := now.Add(-endedInServiceWindow)
	if done := time.Unix(s.endedInServiceUntil.Load(), 0).UTC(); done.After(since) {
		since = done
	}
	if !now.After(since) {
		return 0, nil
	}
	tenants, err := s.store.TenantsWithAlertableCertificates(ctx, since, now)
	if err != nil {
		return 0, err
	}
	queued := 0
	var errs []error
	for _, tenant := range tenants {
		ready, err := s.lifecycleTenantReady(ctx, tenant, "ended certificates")
		if err == nil && ready {
			var n int
			n, err = s.queueEndedInServiceNotices(ctx, tenant, since, now)
			queued += n
			if err != nil {
				err = s.lifecycleTenantError("ended certificates", tenant, err)
			}
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		s.endedInServiceUntil.Store(now.Unix())
	}
	return queued, errors.Join(errs...)
}

func (s *Server) queueEndedInServiceNotices(ctx context.Context, tenant string, since, now time.Time) (int, error) {
	ended, err := s.store.ListAlertableCertificates(ctx, tenant, since, now)
	if err != nil || len(ended) == 0 {
		return 0, err
	}
	announced, err := s.store.AnnouncedCertificateEnds(ctx, tenant, notify.DestinationCertificateEnded)
	if err != nil {
		return 0, err
	}
	byOwner := unannouncedEnds(ended, announced)
	owners := make([]string, 0, len(byOwner))
	for owner := range byOwner {
		owners = append(owners, owner)
	}
	sort.Strings(owners)
	entries := make([]orchestrator.Entry, 0, len(owners))
	for _, ownerID := range owners {
		group := byOwner[ownerID]
		key := endedInServiceNoticeKeyFor(ownerID, group)
		var owner store.Owner
		if ownerID != "" {
			if found, err := s.store.GetOwner(ctx, tenant, ownerID); err == nil {
				owner = found
			} else if !store.IsNotFound(err) {
				return 0, err
			}
		}
		payload, err := json.Marshal(endedInServiceNoticeFor(tenant, key, group, owner))
		if err != nil {
			return 0, err
		}
		entries = append(entries, orchestrator.Entry{
			TenantID: tenant, Destination: notify.DestinationCertificateEnded, IdempotencyKey: key, Payload: payload,
		})
	}
	queued := 0
	// One transaction for all owners: what one notice covers counts as announced for the tenant.
	err = s.store.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		for _, entry := range entries {
			done, err := s.store.OutboxKeyQueuedTx(ctx, tx, tenant, entry.IdempotencyKey)
			if err != nil {
				return err
			}
			if done {
				continue
			}
			inserted, err := s.outbox.EnqueueIfAbsent(ctx, tx, entry)
			if err != nil {
				return err
			}
			if inserted {
				queued++
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return queued, nil
}

// unannouncedEnds groups by owner the certificates that ended after the last end that this
// tenant was told about. A control plane that was restarted looks at the last week again, and
// must not name the same certificate beside a new one.
func unannouncedEnds(ended []store.Certificate, announced time.Time) map[string][]store.Certificate {
	byOwner := map[string][]store.Certificate{}
	for _, cert := range ended {
		if cert.NotAfter == nil || !cert.NotAfter.Truncate(time.Second).After(announced) {
			continue
		}
		owner := ""
		if cert.OwnerID != nil {
			owner = *cert.OwnerID
		}
		byOwner[owner] = append(byOwner[owner], cert)
	}
	return byOwner
}

// The set of certificates names the notice: the same ones are announced once. The key starts with
// the latest end that the notice covers, which AnnouncedCertificateEnds reads back.
func endedInServiceNoticeKeyFor(ownerID string, group []store.Certificate) string {
	fingerprints := make([]string, 0, len(group))
	var latest time.Time
	for _, cert := range group {
		fingerprints = append(fingerprints, cert.Fingerprint)
		if cert.NotAfter.After(latest) {
			latest = *cert.NotAfter
		}
	}
	sort.Strings(fingerprints)
	return "certificates-ended:" + strconv.FormatInt(latest.Unix(), 10) + ":" + ownerID + ":" + trstcrypto.SHA256Hex([]byte(strings.Join(fingerprints, ",")))[:16]
}

func endedInServiceNoticeFor(tenant, key string, group []store.Certificate, owner store.Owner) notify.Alert {
	sort.Slice(group, func(i, j int) bool { return group[i].NotAfter.Before(*group[j].NotAfter) })
	var names []string
	for _, cert := range group {
		if len(names) == endedInServiceNamed {
			break
		}
		name := cert.Subject
		if len(cert.SANs) > 0 {
			name = cert.SANs[0]
		}
		names = append(names, name+" (ended "+notify.TimeText(*cert.NotAfter)+")")
	}
	detail := fmt.Sprintf("%d certificates ended without a warning before, for example while the control plane was off: %s.", len(group), strings.Join(names, ", "))
	if len(group) == 1 {
		detail = "A certificate ended without a warning before, for example while the control plane was off: " + names[0] + "."
	} else if len(group) > len(names) {
		detail = strings.TrimSuffix(detail, ".") + fmt.Sprintf(" and %d more.", len(group)-len(names))
	}
	detail += " Renew them now on the Certificates page. If an agent renews them, check that it is online."
	return notify.Alert{
		Kind: notify.KindCertificateEnded, TenantID: tenant, OperationID: key,
		Subject: names[0], OwnerID: owner.ID, OwnerName: owner.Name, OwnerEmail: owner.Email,
		Severity: notify.AlertSeverityCritical, Detail: detail,
	}
}
