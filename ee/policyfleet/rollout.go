// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Rollouts lists the rollouts, newest first.
func (s *Service) Rollouts(ctx context.Context, tenantID string) ([]*Rollout, error) {
	return list[*Rollout](ctx, s, tenantID, kindRollout)
}

// board is what the decisions of a rollout are made from.
type board struct {
	sites    []*Site
	rollouts []*Rollout // newest first
}

func loadBoard(ctx context.Context, tx pgx.Tx, tenantID string) (board, error) {
	sites, err := loadTx[*Site](ctx, tx, tenantID, kindSite, "")
	if err != nil {
		return board{}, err
	}
	rollouts, err := loadTx[*Rollout](ctx, tx, tenantID, kindRollout, "")
	slices.SortStableFunc(rollouts, func(a, b *Rollout) int { return b.StartedAt.Compare(a.StartedAt) })
	return board{sites: sites, rollouts: rollouts}, err
}

func (b board) site(id string) *Site {
	for _, x := range b.sites {
		if x.ID == id && !x.Removed {
			return x
		}
	}
	return nil
}

func (b board) rollout(id string) *Rollout {
	for _, r := range b.rollouts {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// ask is what the newest rollout that reached the site wants of it.
func (b board) ask(site string) Ask {
	for _, r := range b.rollouts {
		stage := r.stageOf(site)
		if stage == 0 || stage > r.Open || r.leftOut(site) {
			continue
		}
		out := Ask{Action: ActionFollow, RolloutID: r.ID, ReleaseID: r.ReleaseID}
		switch {
		case slices.Contains(r.TakenBack, site):
			out.Action = ActionTakeBack
		case r.State == RolloutPaused || r.State == RolloutHalted:
			out.Action = ActionHold
		}
		return out
	}
	return Ask{Action: ActionNone}
}

// reask records what changed in what is asked of the sites.
func (b board) reask() []pending {
	var out []pending
	for _, site := range b.sites {
		if site.Removed {
			continue
		}
		if ask := b.ask(site.ID); ask != site.Offer {
			site.Offer = ask
			site.OfferSequence++
			out = append(out, event(EventSiteAsked, site))
		}
	}
	return out
}

// follows says whether the site reports that it holds the rollout's release.
func follows(site *Site, r *Rollout) bool {
	return site.Report != nil && !site.Report.Ended && site.Report.ReleaseID == r.ReleaseID && site.Report.State == StateApplied
}

// waiting names the sites of the open stages that the rollout still waits for.
func (b board) waiting(r *Rollout) []string {
	var out []string
	for _, stage := range r.Stages[:r.Open] {
		for _, id := range stage {
			if site := b.site(id); site != nil && !r.leftOut(id) && !follows(site, r) {
				out = append(out, site.Name)
			}
		}
	}
	return out
}

// completed records the end of a rollout whose every site follows it.
func (b board) completed(r *Rollout) []pending {
	if r.State != RolloutRunning || r.Open != len(r.Stages) || len(b.waiting(r)) > 0 {
		return nil
	}
	r.State, r.Why = RolloutCompleted, ""
	return []pending{event(EventRolloutCompleted, r)}
}

// afterReport halts on a failure and notices the end of a rollout. site is the
// record with the new report.
func (s *Service) afterReport(ctx context.Context, tx pgx.Tx, tenantID string, site *Site) ([]pending, error) {
	b, err := loadBoard(ctx, tx, tenantID)
	if err != nil {
		return nil, err
	}
	for i := range b.sites {
		if b.sites[i].ID == site.ID {
			b.sites[i] = site
		}
	}
	report := site.Report
	var out []pending
	r := b.rollout(site.Offer.RolloutID)
	if r == nil {
		return nil, nil
	}
	failed := report.State == StateFailed || report.State == StatePartial
	if failed && r.State == RolloutRunning && report.ReleaseID == r.ReleaseID && report.OfferSequence == site.OfferSequence && !r.leftOut(site.ID) {
		r.State, r.Why = RolloutHalted, site.Name+" reports that applying failed. Nothing new is applied until somebody resumes."
		r.Stops++
		out = append(out, event(EventRolloutHalted, r))
		out = append(out, b.reask()...)
	}
	return append(out, b.completed(r)...), nil
}

// StartRequest offers a published release in stages. The first stage opens at once.
type StartRequest struct {
	ReleaseID string     `json:"release_id"`
	Stages    [][]string `json:"stages"`
}

// Start records a rollout.
func (s *Service) Start(ctx context.Context, tenantID, id, by string, req StartRequest) (*Rollout, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	release, err := s.Release(ctx, tenantID, req.ReleaseID)
	if err != nil {
		return nil, err
	}
	if release.State != ReleasePublished {
		return nil, refuseAs(http.StatusConflict, "Publish release %s before you bring it to a site.", release.Name)
	}
	if len(req.Stages) == 0 || len(req.Stages) > maxStages {
		return nil, refuse("Give 1 to %d stages.", maxStages)
	}
	rollout := &Rollout{ID: id, ReleaseID: release.ID, Stages: req.Stages, Open: 1, State: RolloutRunning, StartedBy: by, StartedAt: s.now()}
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		b, err := loadBoard(ctx, tx, tenantID)
		if err != nil {
			return nil, err
		}
		if existing := b.rollout(id); existing != nil {
			rollout = existing
			return nil, nil
		}
		seen := map[string]bool{}
		for _, stage := range req.Stages {
			if len(stage) == 0 || len(stage) > maxStageSites {
				return nil, refuse("Give every stage 1 to %d sites.", maxStageSites)
			}
			for _, siteID := range stage {
				if b.site(siteID) == nil || seen[siteID] {
					return nil, refuse("Name every site once, and only sites of this center.")
				}
				seen[siteID] = true
			}
		}
		b.rollouts = append([]*Rollout{rollout}, b.rollouts...)
		return append([]pending{event(EventRolloutStarted, rollout)}, b.reask()...), nil
	})
	return rollout, err
}

// decide changes one rollout and records what it then asks of the sites.
func (s *Service) decide(ctx context.Context, tenantID, id, eventType string, change func(b board, r *Rollout) (bool, error)) (*Rollout, error) {
	var out *Rollout
	err := s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		b, err := loadBoard(ctx, tx, tenantID)
		if err != nil {
			return nil, err
		}
		r := b.rollout(id)
		if r == nil {
			return nil, ErrNotFound
		}
		out = r
		changed, err := change(b, r)
		if err != nil || !changed {
			return nil, err
		}
		made := append([]pending{event(eventType, r)}, b.reask()...)
		return append(made, b.completed(r)...), nil
	})
	return out, err
}

// Advanceable says whether the next stage of a rollout may open.
func (s *Service) Advanceable(ctx context.Context, tenantID, id string) (*Rollout, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	var out *Rollout
	err := s.Store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		b, err := loadBoard(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		if out = b.rollout(id); out == nil {
			return ErrNotFound
		}
		return advanceable(b, out)
	})
	return out, err
}

func advanceable(b board, r *Rollout) error {
	switch {
	case r.State != RolloutRunning:
		return refuseAs(http.StatusConflict, "This rollout is not running. Resume it first.")
	case r.Open >= len(r.Stages):
		return refuseAs(http.StatusConflict, "Every stage of this rollout is open.")
	}
	if names := b.waiting(r); len(names) > 0 {
		return refuseAs(http.StatusConflict, "These sites do not follow the release yet: %s. Wait for them, or leave them out with a reason.", strings.Join(names, ", "))
	}
	return nil
}

// Advance opens the next stage. stage is the number of stages that were open when
// the person decided, so that one approval opens one stage.
func (s *Service) Advance(ctx context.Context, tenantID, id string, stage int) (*Rollout, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	return s.decide(ctx, tenantID, id, EventRolloutAdvanced, func(b board, r *Rollout) (bool, error) {
		if r.Open != stage {
			return false, nil
		}
		if err := advanceable(b, r); err != nil {
			return false, err
		}
		r.Open++
		return true, nil
	})
}

// Pause stops anything new from being applied. It needs no license.
func (s *Service) Pause(ctx context.Context, tenantID, id, by string) (*Rollout, error) {
	return s.decide(ctx, tenantID, id, EventRolloutPaused, func(_ board, r *Rollout) (bool, error) {
		if r.State != RolloutRunning {
			return false, refuseAs(http.StatusConflict, "Only a running rollout can be paused.")
		}
		r.State, r.Why = RolloutPaused, by+" paused the rollout."
		r.Stops++
		return true, nil
	})
}

// Resume lets the open stages apply again.
func (s *Service) Resume(ctx context.Context, tenantID, id string) (*Rollout, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	return s.decide(ctx, tenantID, id, EventRolloutResumed, func(_ board, r *Rollout) (bool, error) {
		if r.State != RolloutPaused && r.State != RolloutHalted {
			return false, refuseAs(http.StatusConflict, "Only a paused or halted rollout can be resumed.")
		}
		r.State, r.Why = RolloutRunning, ""
		return true, nil
	})
}

// LeaveOut stops waiting for one site, with a reason. It needs no license.
func (s *Service) LeaveOut(ctx context.Context, tenantID, id, siteID, reason, by string) (*Rollout, error) {
	reason, err := text("the reason", reason, maxTextRunes)
	if err != nil {
		return nil, err
	}
	return s.decide(ctx, tenantID, id, EventRolloutLeftOut, func(_ board, r *Rollout) (bool, error) {
		if r.stageOf(siteID) == 0 {
			return false, refuse("That site is not part of this rollout.")
		}
		if r.leftOut(siteID) {
			return false, nil
		}
		r.LeftOut = append(r.LeftOut, LeftOut{SiteID: siteID, Reason: reason, DecidedBy: by, At: s.now()})
		return true, nil
	})
}

// TakeBackRequest asks sites to restore what they had before the release.
type TakeBackRequest struct {
	Sites  []string `json:"sites,omitempty"`
	Reason string   `json:"reason"`
}

// TakeBack asks the named sites, or every site that was offered the release, to
// put back what they had. It needs no license. Each site does it itself.
func (s *Service) TakeBack(ctx context.Context, tenantID, id, by string, req TakeBackRequest) (*Rollout, error) {
	reason, err := text("the reason", req.Reason, maxTextRunes)
	if err != nil {
		return nil, err
	}
	return s.decide(ctx, tenantID, id, EventRolloutTakenBack, func(_ board, r *Rollout) (bool, error) {
		var offered []string
		for _, stage := range r.Stages[:r.Open] {
			offered = append(offered, stage...)
		}
		wanted := req.Sites
		if len(wanted) == 0 {
			wanted = offered
		}
		for _, siteID := range wanted {
			if !slices.Contains(offered, siteID) {
				return false, refuse("Take a release back only from sites that were offered it.")
			}
			if !slices.Contains(r.TakenBack, siteID) {
				r.TakenBack = append(r.TakenBack, siteID)
			}
		}
		slices.Sort(r.TakenBack)
		r.Why = by + " took the release back: " + reason
		r.State = RolloutHalted
		r.Stops++
		if len(r.TakenBack) == len(offered) {
			r.State = RolloutWithdrawn
		}
		return true, nil
	})
}
