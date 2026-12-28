// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

// commandID names what a change creates, so that a change that is sent again
// after a stop in the middle makes the same thing and not a second one.
func commandID(tenantID string, r *http.Request) string {
	return uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+r.Method+" "+r.URL.Path+"\x00"+r.Header.Get("Idempotency-Key"))).String()
}

func apiError(err error) error {
	var said refusal
	switch {
	case errors.As(err, &said):
		return api.ErrStatus(said.status, said.sentence)
	case errors.Is(err, ErrNotFound):
		return api.ErrStatus(http.StatusNotFound, "There is no such access review, round, delegation or exception.")
	}
	return err
}

type list[T any] struct {
	Items []T `json:"items"`
}

type roundRequest struct {
	EndsAt *time.Time `json:"ends_at,omitempty"`
}

type decisionsRequest struct {
	Decisions []DecisionRequest `json:"decisions"`
}

type reassignRequest struct {
	ItemIDs  []string `json:"item_ids"`
	Reviewer string   `json:"reviewer"`
	Reason   string   `json:"reason"`
}

type withdrawalRequest struct {
	ItemID string `json:"item_id"`
}

type queue struct {
	Rows       []queueRow      `json:"items"`
	Exceptions []ExceptionView `json:"exceptions"`
}

type queueRow struct {
	ItemView
	CampaignName string    `json:"campaign_name"`
	EndsAt       time.Time `json:"ends_at"`
}

func (s *Service) view(ctx context.Context, tenantID, roundID string, reader Reader) (RoundView, error) {
	none := RoundView{}
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil {
		return none, err
	}
	c, err := s.campaign(ctx, tenantID, round.CampaignID)
	if err != nil {
		return none, err
	}
	rows, err := s.rows(ctx, tenantID, roundID)
	if err != nil {
		return none, err
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return none, err
	}
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return none, err
	}
	items, leftOut := s.audience(reader, c, round, delegations).rows(rows, d)
	out := RoundView{RoundSummary: summary(round, rows), CampaignName: c.Definition.Name, Problems: problems(round, rows, d), Items: items}
	if leftOut > 0 {
		out.Problems = append(out.Problems, leftOutSentence(leftOut))
	}
	if undecided := keptBySilence(round, c.Definition, rows); undecided > 0 {
		out.Problems = append(out.Problems, fmt.Sprintf("Nobody decided %d rows and they stay as they are: the round ended before its %d days were over, or they are accounts for emergencies.",
			undecided, c.Definition.WindowDays))
	}
	return out, nil
}

func (s *Service) campaignList(ctx context.Context, tenantID string) (list[CampaignView], error) {
	out := list[CampaignView]{Items: []CampaignView{}}
	campaigns, err := s.campaigns(ctx, tenantID)
	if err != nil {
		return out, err
	}
	for _, c := range campaigns {
		view := campaignView(c)
		rounds, err := s.rounds(ctx, tenantID, c.ID)
		if err != nil {
			return out, err
		}
		for i, r := range rounds {
			rows, err := s.rows(ctx, tenantID, r.ID)
			if err != nil {
				return out, err
			}
			view.Rounds = append(view.Rounds, summary(r, rows))
			if i == 7 {
				break
			}
		}
		out.Items = append(out.Items, view)
	}
	return out, nil
}

// queue is everything that waits for this reader: rows of open rounds they may
// decide now, and exceptions they are asked about.
func (s *Service) queue(ctx context.Context, tenantID string, reader Reader) (queue, error) {
	out := queue{Rows: []queueRow{}, Exceptions: []ExceptionView{}}
	rows, err := s.waiting(ctx, tenantID)
	if err != nil {
		return out, err
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return out, err
	}
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return out, err
	}
	rounds, campaigns := map[string]Round{}, map[string]Campaign{}
	for _, row := range rows {
		round, ok := rounds[row.RoundID]
		if !ok {
			if round, err = s.round(ctx, tenantID, row.RoundID); err != nil {
				return out, err
			}
			rounds[row.RoundID] = round
		}
		c, ok := campaigns[round.CampaignID]
		if !ok {
			if c, err = s.campaign(ctx, tenantID, round.CampaignID); err != nil {
				return out, err
			}
			campaigns[round.CampaignID] = c
		}
		_, why, err := s.authority(ctx, d, c, round, row, delegations, reader.Subject)
		if err != nil {
			return out, err
		}
		if why == "" && s.now().Before(round.EndsAt) {
			out.Rows = append(out.Rows, queueRow{ItemView: itemView(row, d, reader), CampaignName: c.Definition.Name, EndsAt: round.EndsAt})
		}
	}
	exceptions, err := s.exceptions(ctx, tenantID)
	if err != nil {
		return out, err
	}
	for _, x := range exceptions {
		mine := x.GrantedBy == reader.Subject || x.Accountable == reader.Subject
		for _, del := range delegations {
			mine = mine || (del.Active(s.now()) && del.Reviewer == x.GrantedBy && del.Delegate == reader.Subject)
		}
		if mine && x.EndedAt == nil && x.AskedAt != nil {
			out.Exceptions = append(out.Exceptions, exceptionView(x))
		}
	}
	return out, nil
}

// ServeAccessCampaigns implements api.AccessCampaignService. The route has
// already checked the caller's permission; whose row is whose is read again
// here, every time.
func (s *Service) ServeAccessCampaigns(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	id := r.PathValue("id")
	if id != "" {
		parsed, err := uuid.Parse(id)
		if err != nil {
			a.WriteError(w, apiError(ErrNotFound))
			return
		}
		id = parsed.String()
	}
	ctx := r.Context()
	actor, err := a.RequestPrincipal(r)
	if err != nil {
		a.WriteProblemUnauthorized(w)
		return
	}
	manages := a.Permits(r, tenantID, authz.AccessWrite)
	reader := Reader{Subject: actor.Subject, Owners: a.Permits(r, tenantID, authz.OwnersRead), Manages: manages,
		Audits: a.Permits(r, tenantID, authz.AuditRead),
		// A deny rule written for the address of a project holds here too.
		Project: func(slug string) bool {
			own := r.Clone(r.Context())
			own.Method, own.URL.Path, own.URL.RawPath = http.MethodGet, "/api/v1/secrets/projects/"+slug, ""
			return a.Permits(own, tenantID, authz.SecretsRead)
		}}
	change := func(status int, do func(ctx context.Context, tenantID string) (any, error)) {
		a.Mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
			out, err := do(ctx, tenantID)
			return status, out, apiError(err)
		})
	}
	read := func(out any, err error) {
		if err != nil {
			a.WriteError(w, apiError(err))
			return
		}
		a.WriteJSON(w, http.StatusOK, out)
	}
	decode := func(v any) bool {
		if err := api.DecodeJSONStrict(r, v); err != nil {
			a.WriteError(w, api.ErrWithStatus(http.StatusBadRequest, err))
			return false
		}
		return true
	}
	campaign := func(c Campaign, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return campaignView(c), nil
	}
	switch op {
	case "listAccessCampaigns":
		out, err := s.campaignList(ctx, tenantID)
		read(out, err)
	case "createAccessCampaign":
		var def Definition
		if decode(&def) {
			change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
				return campaign(s.Define(ctx, tenantID, commandID(tenantID, r), actor, def))
			})
		}
	case "stopAccessCampaign":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return campaign(s.Stop(ctx, tenantID, id)) })
	case "startAccessCampaignRound":
		var req roundRequest
		// Every field of a round has a default, so the body may be left out.
		if err := api.DecodeOptionalJSON(r, &req); err != nil {
			a.WriteError(w, api.ErrWithStatus(http.StatusBadRequest, err))
		} else {
			change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
				round, err := s.Start(ctx, tenantID, id, req.EndsAt)
				if err != nil {
					return nil, err
				}
				return s.view(ctx, tenantID, round.ID, reader)
			})
		}
	case "getAccessCampaignRound":
		out, err := s.view(ctx, tenantID, id, reader)
		read(out, err)
	case "closeAccessCampaignRound":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			if err := s.Close(ctx, tenantID, id, actor.Subject); err != nil {
				return nil, err
			}
			return s.view(ctx, tenantID, id, reader)
		})
	case "reassignAccessCampaignItems":
		var req reassignRequest
		if decode(&req) {
			change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
				if err := s.Reassign(ctx, tenantID, id, actor, req.Reviewer, req.Reason, req.ItemIDs); err != nil {
					return nil, err
				}
				return s.view(ctx, tenantID, id, reader)
			})
		}
	case "retryAccessCampaignWithdrawal":
		var req withdrawalRequest
		if decode(&req) {
			change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
				if _, err := uuid.Parse(req.ItemID); err != nil {
					return nil, ErrNotFound
				}
				if err := s.Retry(ctx, tenantID, id, req.ItemID, actor); err != nil {
					return nil, err
				}
				return s.view(ctx, tenantID, id, reader)
			})
		}
	case "getAccessCampaignResult":
		out, err := s.Result(ctx, tenantID, id, reader)
		read(out, err)
	case "listAccessCampaignQueue":
		out, err := s.queue(ctx, tenantID, reader)
		read(out, err)
	case "decideAccessCampaignItems":
		var req decisionsRequest
		if decode(&req) {
			change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
				return s.Decide(ctx, tenantID, commandID(tenantID, r), id, actor, req.Decisions)
			})
		}
	case "listAccessDelegations":
		all, err := s.delegations(ctx, tenantID)
		seesAll := a.Permits(r, tenantID, authz.AccessRead)
		out := list[DelegationView]{Items: []DelegationView{}}
		for _, d := range all {
			if seesAll || slices.Contains([]string{d.Reviewer, d.Delegate}, actor.Subject) {
				out.Items = append(out.Items, s.delegationView(d))
			}
		}
		read(out, err)
	case "createAccessDelegation":
		var req struct {
			Reviewer string     `json:"reviewer,omitempty"`
			Delegate string     `json:"delegate"`
			From     *time.Time `json:"from,omitempty"`
			Until    time.Time  `json:"until"`
			Reason   string     `json:"reason"`
		}
		if decode(&req) {
			set := DelegationSet{Reviewer: req.Reviewer, Delegate: req.Delegate, Until: req.Until, Reason: req.Reason}
			if req.From != nil {
				set.From = *req.From
			}
			change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
				d, err := s.Delegate(ctx, tenantID, commandID(tenantID, r), actor.Subject, manages, set)
				if err != nil {
					return nil, err
				}
				if err := s.tellDelegate(ctx, tenantID); err != nil {
					s.warn("access reviews could not send the delegate's message yet", err)
				}
				return s.delegationView(d), nil
			})
		}
	case "endAccessDelegation":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			d, err := s.EndDelegation(ctx, tenantID, id, actor.Subject, manages)
			if err != nil {
				return nil, err
			}
			return s.delegationView(d), nil
		})
	case "listAccessExceptions":
		all, err := s.exceptions(ctx, tenantID)
		out := list[ExceptionView]{Items: []ExceptionView{}}
		who := audience{reader: reader}
		for _, x := range all {
			kind := ""
			if strings.HasPrefix(x.Ref, "secret-member:") {
				kind = KindProject
			}
			if who.sees(kind, x.Ref, x.GrantedBy == reader.Subject || x.Accountable == reader.Subject) {
				out.Items = append(out.Items, exceptionView(x))
			}
		}
		read(out, err)
	case "answerAccessException":
		var req ExceptionAnswer
		if decode(&req) {
			change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
				x, err := s.Answer(ctx, tenantID, id, actor, manages, req)
				if err != nil {
					return nil, err
				}
				return exceptionView(x), nil
			})
		}
	default:
		a.WriteError(w, apiError(ErrNotFound))
	}
}
