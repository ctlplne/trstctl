// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/jose"
)

// ResultArtifact binds a signature to the result of a recurring access review.
const ResultArtifact = jose.ArtifactAccessCampaignResult

type resultCheck struct {
	At     time.Time `json:"at"`
	Gone   bool      `json:"gone"`
	Detail string    `json:"detail"`
}

type resultRow struct {
	ItemView
	// CheckedAgain is what the check found when this result was made.
	CheckedAgain *resultCheck `json:"checked_again,omitempty"`
}

type result struct {
	Format     string          `json:"format"`
	TenantID   string          `json:"tenant_id"`
	Campaign   CampaignView    `json:"campaign"`
	Round      RoundSummary    `json:"round"`
	MadeAt     time.Time       `json:"made_at"`
	Rows       []resultRow     `json:"rows"`
	Exceptions []ExceptionView `json:"exceptions"`
	StayedOpen []string        `json:"stayed_open"`
	NotDecided []string        `json:"not_decided"`
	// LeftOut counts the rows that the reader may not read.
	LeftOut int `json:"rows_left_out,omitempty"`
}

// Result signs what a closed round came to: who decided what and when, the
// exceptions, the withdrawals with their proof and what stayed open. Every
// withdrawal is checked again while it is made. reader sets which names the
// person who asks may see.
func (s *Service) Result(ctx context.Context, tenantID, roundID string, reader Reader) (api.CertificationResult, error) {
	none := api.CertificationResult{}
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil {
		return none, err
	}
	if round.State != roundClosed {
		return none, refuseAs(http.StatusConflict, "This round is still open. Its result is signed once it has ended; close it to end it now.")
	}
	if s.Signer == nil {
		return none, refuse("A signed result needs the audit signing key, which is not configured. Start the control plane with its signer.")
	}
	c, err := s.campaign(ctx, tenantID, round.CampaignID)
	if err != nil {
		return none, err
	}
	rows, err := s.rows(ctx, tenantID, roundID)
	if err != nil {
		return none, err
	}
	exceptions, err := s.roundExceptions(ctx, tenantID, roundID)
	if err != nil {
		return none, err
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return none, err
	}
	out := result{Format: "access-campaign-result/v1", TenantID: tenantID, Campaign: campaignView(c), Round: summary(round, rows),
		MadeAt: s.now(), Rows: []resultRow{}, Exceptions: []ExceptionView{}, StayedOpen: []string{}, NotDecided: []string{}}
	slices.SortFunc(rows, func(a, b Row) int { return strings.Compare(a.Ref, b.Ref) })
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return none, err
	}
	who := s.audience(reader, c, round, delegations)
	for _, row := range rows {
		seen, leftOut := who.rows([]Row{row}, d)
		if leftOut > 0 {
			out.LeftOut++
			continue
		}
		rr := resultRow{ItemView: seen[0]}
		if row.Withdrawal != "" {
			gone, detail, err := s.api.AccessGone(ctx, tenantID, row.Ref)
			if err != nil {
				return none, err
			}
			rr.CheckedAgain = &resultCheck{At: s.now(), Gone: gone, Detail: detail}
			if !gone {
				out.StayedOpen = append(out.StayedOpen, row.Ref)
			}
		}
		if row.Decision == "" {
			out.NotDecided = append(out.NotDecided, row.Ref)
		}
		out.Rows = append(out.Rows, rr)
	}
	for _, x := range exceptions {
		if slices.ContainsFunc(out.Rows, func(r resultRow) bool { return r.ID == x.ItemID }) {
			out.Exceptions = append(out.Exceptions, exceptionView(x))
		}
	}
	body, err := json.Marshal(out)
	if err != nil {
		return none, err
	}
	signature, err := s.Signer.SignArtifact(ResultArtifact, body)
	if err != nil {
		return none, err
	}
	return api.CertificationResult{Artifact: ResultArtifact, Result: body, Signature: signature}, nil
}
