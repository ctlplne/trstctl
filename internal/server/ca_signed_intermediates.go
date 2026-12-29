// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/caevent"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// ListSignedIntermediates lists the CA certificates that caID signed for keys held
// outside trstctl, with who allowed each, and says how far back the list is complete.
func (h *caHierarchyService) ListSignedIntermediates(ctx context.Context, tenantID, caID string, limit int, after *store.CASignedIntermediateCursor) (api.CASignedIntermediateList, error) {
	if _, err := h.store.GetCAAuthority(ctx, tenantID, caID); err != nil {
		return api.CASignedIntermediateList{}, err
	}
	rows, more, err := h.store.ListCASignedIntermediates(ctx, tenantID, caID, limit, after)
	if err != nil {
		return api.CASignedIntermediateList{}, err
	}
	before, err := h.signedBeforeCertificatesWereKept(ctx, tenantID, caID)
	if err != nil {
		return api.CASignedIntermediateList{}, err
	}
	out := api.CASignedIntermediateList{Items: make([]api.CASignedIntermediate, 0, len(rows)), Before: before}
	ceremonies := map[string]ceremonyPeople{}
	now := time.Now().UTC()
	for _, row := range rows {
		item, err := h.signedIntermediateItem(ctx, tenantID, row, ceremonies, now)
		if err != nil {
			return api.CASignedIntermediateList{}, err
		}
		out.Items = append(out.Items, item)
	}
	if more && len(rows) > 0 {
		last := rows[len(rows)-1]
		out.NextCursor = api.EncodeSignedIntermediateCursor(last.SignedAt, last.Serial)
	}
	return out, nil
}

type ceremonyPeople struct {
	opener    string
	approvers []string
}

func (h *caHierarchyService) signedIntermediateItem(ctx context.Context, tenantID string, row store.CASignedIntermediate,
	ceremonies map[string]ceremonyPeople, now time.Time,
) (api.CASignedIntermediate, error) {
	info, err := certinfo.Inspect(row.CertificatePEM)
	if err != nil {
		return api.CASignedIntermediate{}, fmt.Errorf("server: read CA certificate %s: %w", row.Serial, err)
	}
	// The event says who allowed the signing. Without it the certificate is still listed.
	event, found, err := h.log.EventByID(ctx, row.EventID)
	if err != nil {
		return api.CASignedIntermediate{}, err
	}
	var signed projections.CAIntermediateSigned
	if !found || event.TenantID != tenantID || json.Unmarshal(event.Data, &signed) != nil || signed.Fingerprint != row.Fingerprint {
		signed = projections.CAIntermediateSigned{}
	}
	item := api.CASignedIntermediate{
		CertificateID: row.CertificateID, Serial: store.DisplaySerial(row.Serial), Subject: info.Subject,
		Fingerprint: row.Fingerprint, Status: "active", SignedAt: row.SignedAt,
		NotBefore: info.NotBefore, NotAfter: info.NotAfter, MaxPathLen: info.MaxPathLen,
		PermittedDNSDomains: nonNil(info.PermittedDNSDomains), ExcludedDNSDomains: nonNil(info.ExcludedDNSDomains),
		PermittedURIDomains: nonNil(info.PermittedURIDomains),
		CeremonyID:          signed.CeremonyID, CertificatePEM: string(row.CertificatePEM),
		StandingApprovalID: signed.StandingApprovalID, CeremonyApprovedBy: []string{},
	}
	switch {
	case row.LedgerRevokedAt != nil || row.Status == "revoked":
		item.Status, item.RevokedAt, item.RevocationReason = "revoked", firstTime(row.LedgerRevokedAt, row.InventoryRevokedAt), row.RevocationReason
	case now.After(info.NotAfter):
		item.Status = "ended"
	}
	people, cached := ceremonies[signed.CeremonyID]
	if signed.CeremonyID == "" {
		people, cached = ceremonyPeople{approvers: []string{}}, true
	}
	if !cached {
		if people, err = h.ceremonyPeople(ctx, tenantID, signed.CeremonyID); err != nil {
			return api.CASignedIntermediate{}, err
		}
		ceremonies[signed.CeremonyID] = people
	}
	item.CeremonyOpenedBy, item.CeremonyApprovedBy = people.opener, people.approvers
	if signed.StandingApprovalID != "" {
		approval, err := h.store.GetCAUpstreamStandingApproval(ctx, tenantID, signed.StandingApprovalID)
		if err != nil && !store.IsNotFound(err) {
			return api.CASignedIntermediate{}, err
		}
		item.StandingApprovalPrincipal = approval.Principal
	}
	return item, nil
}

func (h *caHierarchyService) ceremonyPeople(ctx context.Context, tenantID, ceremonyID string) (ceremonyPeople, error) {
	ceremony, err := h.store.GetKeyCeremony(ctx, tenantID, ceremonyID)
	if store.IsNotFound(err) {
		return ceremonyPeople{approvers: []string{}}, nil
	}
	if err != nil {
		return ceremonyPeople{}, err
	}
	evidence, err := h.store.ListKeyCeremonyApprovalEvidence(ctx, tenantID, ceremonyID)
	if err != nil {
		return ceremonyPeople{}, err
	}
	people := ceremonyPeople{opener: ceremony.Opener, approvers: []string{}}
	for _, approval := range evidence {
		if !slices.Contains(people.approvers, approval.Custodian) {
			people.approvers = append(people.approvers, approval.Custodian)
		}
	}
	return people, nil
}

// signedBeforeCertificatesWereKept reads the CA certificates that the CA signed while the
// event kept only a serial and a date. There are few of them, one per ceremony.
func (h *caHierarchyService) signedBeforeCertificatesWereKept(ctx context.Context, tenantID, caID string) (api.CASignedIntermediatesBefore, error) {
	var before api.CASignedIntermediatesBefore
	err := h.log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		head, err := h.log.LastSequence(readCtx)
		if err != nil {
			return err
		}
		return h.log.ReplayTenantTypesThrough(readCtx, tenantID, 1, head, []string{projections.EventCAIntermediateCSRIssued}, func(e events.Event) error {
			if caevent.SignedIntermediateKeepsCertificate(e.Data) {
				return nil
			}
			var legacy projections.CAIntermediateSignedV1
			if err := json.Unmarshal(e.Data, &legacy); err != nil {
				return err
			}
			if legacy.CAID != caID || legacy.Serial == "" {
				return nil
			}
			at := e.Time.UTC()
			before.Count++
			if before.OldestSignedAt == nil || at.Before(*before.OldestSignedAt) {
				before.OldestSignedAt, before.OldestSerial = &at, store.DisplaySerial(legacy.Serial)
			}
			if before.CompleteSince == nil || at.After(*before.CompleteSince) {
				before.CompleteSince = &at
			}
			return nil
		})
	})
	return before, err
}

func nonNil(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}

func firstTime(times ...*time.Time) *time.Time {
	for _, t := range times {
		if t != nil {
			return t
		}
	}
	return nil
}
