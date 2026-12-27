// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/protocols/ari"
	"trstctl.com/trstctl/internal/store"
)

// ACMEARIPosture builds the authenticated operator view from two independent
// truths: the live ACME publisher map and the tenant-scoped lifecycle
// projections. A computable window is not called published unless the running
// ACME server will actually answer renewalInfo for its RFC 9773 identifier.
func (s *Server) ACMEARIPosture(
	ctx context.Context,
	tenantID, afterID string,
	limit int,
	at time.Time,
) (api.ACMEARIPosture, string, error) {
	posture := api.ACMEARIPosture{
		Served:            true,
		GeneratedAt:       at.UTC(),
		PublicationStatus: api.ACMEARIPublicationNotServed,
		SchedulerStatus:   api.ACMEARISchedulerDisabled,
		Items:             []api.ACMEARICertificatePosture{},
	}
	if s.lifecycleRenewBefore > 0 {
		posture.SchedulerStatus = api.ACMEARISchedulerEnabled
	}

	var publisher interface {
		LookupRenewalInfoContext(context.Context, string, time.Time) (ari.RenewalInfo, bool, error)
	}
	if s.protocols != nil &&
		s.protocols.acme != nil &&
		s.protocols.acmeTenant == tenantID &&
		(s.protocols.activation == nil || s.protocols.activation.Active()) {
		publisher = s.protocols.acme
		posture.PublicationStatus = api.ACMEARIPublicationServed
		posture.PublicationEndpoint = "/acme/renewal-info/{certid}"
	}

	rows, err := s.store.ListACMEARIPosturePage(ctx, tenantID, afterID, limit)
	if err != nil {
		return api.ACMEARIPosture{}, "", err
	}
	posture.Items = make([]api.ACMEARICertificatePosture, 0, len(rows))
	for _, row := range rows {
		item := api.ACMEARICertificatePosture{
			CertificateID:     row.CertificateID,
			IdentityID:        row.IdentityID,
			IdentityName:      row.IdentityName,
			CertificateStatus: row.CertificateStatus,
			PublicationStatus: api.ACMEARICertificateIdentifierUnavailable,
			WindowSource:      api.ACMEARIWindowNone,
			SchedulerStatus:   initialACMEARISchedulerStatus(row.CertificateStatus, row.IdentityID, posture.SchedulerStatus),
			SchedulerSource:   api.ACMEARISourceNone,
		}
		if row.IssuingExternalCAID != "" {
			item.UpstreamAuthorityID = row.IssuingExternalCAID
			item.UpstreamStatus = api.ACMEARIUpstreamNotRequested
			item.UpstreamProvenance = projections.ACMEUpstreamARIProvenanceAuthenticatedIssuer
		}

		if len(row.CertificateDER) > 0 {
			if certID, certErr := certinfo.ARICertID(row.CertificateDER); certErr == nil {
				item.ARICertificateID = certID
				item.PublicationStatus = api.ACMEARICertificateNotPublished
				if publisher != nil && row.IssuingExternalCAID == "" {
					info, published, err := publisher.LookupRenewalInfoContext(ctx, certID, at)
					if err != nil {
						return api.ACMEARIPosture{}, "", err
					}
					if published {
						item.PublicationStatus = api.ACMEARICertificatePublished
						item.WindowSource = api.ACMEARIWindowServedACME
						item.SuggestedWindow = &api.ACMEARIWindow{
							Start: info.SuggestedWindow.Start.UTC(),
							End:   info.SuggestedWindow.End.UTC(),
						}
					}
				}
				if err := s.applyUpstreamARIObservation(ctx, tenantID, row, certID, &item); err != nil {
					return api.ACMEARIPosture{}, "", err
				}
			}
		}
		if item.SuggestedWindow == nil && row.NotBefore != nil {
			window := ari.SuggestWindow(row.NotBefore.UTC(), row.NotAfter.UTC(), at, false)
			item.SuggestedWindow = &api.ACMEARIWindow{Start: window.Start.UTC(), End: window.End.UTC()}
			item.WindowSource = api.ACMEARIWindowLocalEstimate
		}

		if row.RotationRunID != "" {
			item.RotationRunID = row.RotationRunID
			item.SchedulerStatus = normalizeACMEARIRunStatus(row.RotationRunStatus)
			item.SchedulerSource = classifyACMEARISchedulerSource(row.RotationRunTrigger, row.RotationRunReason)
			item.SchedulerConsumed = item.SchedulerSource == api.ACMEARISourceARI
			if item.SchedulerConsumed && row.RotationRunCreated != nil {
				consumedAt := row.RotationRunCreated.UTC()
				item.ConsumedAt = &consumedAt
			}
		}

		posture.Items = append(posture.Items, item)
		posture.Summary.AffectedCertificates++
		if item.PublicationStatus == api.ACMEARICertificatePublished {
			posture.Summary.Published++
		}
		if item.SchedulerStatus == api.ACMEARIRunPending {
			posture.Summary.SchedulerPending++
		}
		if item.SchedulerConsumed {
			posture.Summary.SchedulerConsumed++
		}
		if item.SchedulerStatus == api.ACMEARIRunFailed {
			posture.Summary.SchedulerFailed++
		}
	}
	nextID := ""
	if len(rows) == limit {
		nextID = rows[len(rows)-1].CertificateID
	}
	return posture, nextID, nil
}

func initialACMEARISchedulerStatus(certificateStatus, identityID, schedulerStatus string) string {
	if certificateStatus == "active" && identityID != "" && schedulerStatus == api.ACMEARISchedulerEnabled {
		return api.ACMEARIRunPending
	}
	return api.ACMEARIRunNotApplicable
}

func normalizeACMEARIRunStatus(status string) string {
	switch status {
	case api.ACMEARIRunRunning, api.ACMEARIRunSucceeded, api.ACMEARIRunFailed:
		return status
	default:
		return api.ACMEARIRunPending
	}
}

func classifyACMEARISchedulerSource(trigger, reason string) string {
	switch {
	case trigger == "scheduler" && (strings.HasPrefix(reason, lifecycleARIRenewalReasonPrefix) ||
		strings.HasPrefix(reason, lifecycleUpstreamARIRenewalReasonPrefix)):
		return api.ACMEARISourceARI
	case trigger == "scheduler" && strings.HasPrefix(reason, lifecycleFixedRenewalReasonPrefix):
		return api.ACMEARISourceFixedThreshold
	case trigger == "scheduler":
		return api.ACMEARISourceUnknownScheduler
	case trigger != "":
		return api.ACMEARISourceManual
	default:
		return api.ACMEARISourceNone
	}
}

// applyUpstreamARIObservation folds the retained upstream renewalInfo
// observation into one posture row. An authenticated-issuer observation must
// match the certificate's recorded external issuer; a discovered leaf's
// observation (A51) is bound by a declared issuer key id instead and names
// the authority it was matched to.
func (s *Server) applyUpstreamARIObservation(ctx context.Context, tenantID string, row store.ACMEARIPostureRow, certID string, item *api.ACMEARICertificatePosture) error {
	observed, err := s.store.GetACMEUpstreamARI(ctx, tenantID, row.CertificateID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	provenance, _ := projections.NormalizeACMEUpstreamARIProvenance(observed.Provenance)
	if row.IssuingExternalCAID != "" {
		if observed.AuthorityID != row.IssuingExternalCAID || provenance != projections.ACMEUpstreamARIProvenanceAuthenticatedIssuer {
			return fmt.Errorf("ARI observation does not match certificate %s", row.CertificateID)
		}
	} else {
		if provenance != projections.ACMEUpstreamARIProvenanceIssuerKeyID {
			return fmt.Errorf("ARI observation does not match certificate %s", row.CertificateID)
		}
		item.UpstreamAuthorityID = observed.AuthorityID
	}
	if observed.Fingerprint != row.Fingerprint || observed.ARICertificateID != certID {
		return fmt.Errorf("ARI observation does not match certificate %s", row.CertificateID)
	}
	item.UpstreamProvenance = provenance
	item.UpstreamStatus = observed.Status
	item.UpstreamErrorClass = observed.ErrorClass
	item.UpstreamFetchedAt = observed.FetchedAt
	item.UpstreamExplanationURL = observed.ExplanationURL
	if row.CertificateStatus == "active" && row.NotAfter.After(observed.NextPollAt) {
		next := observed.NextPollAt.UTC()
		item.UpstreamNextPollAt = &next
	}
	if observed.CanSchedule() {
		item.SuggestedWindow = &api.ACMEARIWindow{Start: observed.WindowStart.UTC(), End: observed.WindowEnd.UTC()}
		item.WindowSource = api.ACMEARIWindowUpstreamCA
	}
	return nil
}
