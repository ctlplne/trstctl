// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
)

const maxExemptionTerm = 366 * 24 * time.Hour

// Keep is a local setting that stays as it is instead of the release's, with the
// exemption that says who answers for it.
type Keep struct {
	Kind                string    `json:"kind"`
	Key                 string    `json:"key"`
	AccountableOwner    string    `json:"accountable_owner,omitempty"`
	Reason              string    `json:"reason,omitempty"`
	CompensatingControl string    `json:"compensating_control,omitempty"`
	EndsAt              time.Time `json:"ends_at,omitzero"`
}

func (k Keep) ref() Ref { return refOfState(k.Kind, strings.TrimSpace(k.Key)) }

// PreviewRequest names the objects that are to stay as they are here, and the
// exempted ones that are to be as the release says again.
type PreviewRequest struct {
	Keep    []Ref `json:"keep,omitempty"`
	PutBack []Ref `json:"put_back,omitempty"`
}

// Conflict is an object that a local change and the release disagree on.
type Conflict struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
	Why  string `json:"why"`
}

// Preview says what applying the offered release would do here.
type Preview struct {
	Action        string `json:"action"`
	ReleaseID     string `json:"release_id"`
	ReleaseNumber int    `json:"release_number"`
	ReleaseName   string `json:"release_name"`
	// Plan is this installation's own plan of the change, empty when every object stays.
	Plan        api.ChangePlan          `json:"plan"`
	Conflicts   []Conflict              `json:"conflicts"`
	Exempted    []Ref                   `json:"exempted"`
	NotRestored []api.ChangeNotRestored `json:"not_restored"`
	// PolicyModule is the rule that the release brings, to try on past requests.
	PolicyModule string `json:"policy_module,omitempty"`
	// Try is how that rule would have decided the requests of the last 30 days.
	Try any `json:"try,omitempty"`
	// TryNote says why the rule was not tried.
	TryNote string `json:"try_note,omitempty"`
}

// planned is what one apply of the offered release would do.
type planned struct {
	center   *Center
	release  *Release
	changes  api.ChangeSet
	exempted []Ref
}

// planned reads the offered release and takes away what stays as it is: what
// the caller keeps, and what an open exemption covers unless the caller puts it
// back.
func (s *Service) planned(ctx context.Context, tenantID, id string, keep, putBack []Ref) (planned, error) {
	var out planned
	c, err := s.Center(ctx, tenantID, id)
	if err != nil {
		return out, err
	}
	out.center = c
	if err := active(c); err != nil {
		return out, err
	}
	offered := c.Offer
	if offered == nil || offered.Release == nil {
		return out, refuseAs(http.StatusConflict, "The center has not offered a release. Check for the newest offer.")
	}
	out.release = offered.Release
	switch offered.Action {
	case ActionHold:
		return out, refuseAs(http.StatusConflict, "%s paused this rollout. Nothing new is applied until it goes on.", c.Name)
	case ActionFollow:
		if missing := notAccepted(out.release, c.Kinds); len(missing) > 0 {
			return out, refuseAs(http.StatusForbidden, "%s", unaccepted(missing))
		}
		out.changes = out.release.ChangeSet
	case ActionTakeBack:
		top := c.applied()
		if top == nil || top.ReleaseID != out.release.ID {
			if slices.ContainsFunc(c.History, func(h Applied) bool { return h.ReleaseID == out.release.ID }) {
				return out, refuseAs(http.StatusConflict, "Release %d was applied after this one. Take that one back first.", top.Number)
			}
			return out, refuseAs(http.StatusConflict, "Nothing of this release is applied here.")
		}
		out.changes = top.Undo
	}
	exemptions, err := s.Exemptions(ctx, tenantID)
	if err != nil {
		return out, err
	}
	kept := map[Ref]bool{}
	for _, r := range keep {
		kept[refOfState(r.Kind, strings.TrimSpace(r.Key))] = true
	}
	held := map[Ref]bool{}
	for _, r := range refsOf(out.changes) {
		held[r] = true
	}
	for r := range kept {
		if !held[r] {
			return out, refuse("Keep only objects that the release holds.")
		}
	}
	back := map[Ref]bool{}
	for _, r := range putBack {
		back[refOfState(r.Kind, strings.TrimSpace(r.Key))] = true
	}
	for _, e := range exemptions {
		if e.CenterID == id && e.open(s.now()) && held[e.Object] && !back[e.Object] {
			kept[e.Object] = true
		}
	}
	for _, r := range refsOf(out.changes) {
		if kept[r] {
			out.exempted = append(out.exempted, r)
		}
	}
	out.changes = only(out.changes, func(r Ref) bool { return !kept[r] })
	out.changes.Name, out.changes.Description = "policy release "+strconv.Itoa(out.release.Number), ""
	return out, nil
}

func (s *Service) plan(ctx context.Context, tenantID string, changes api.ChangeSet) (api.ChangePlan, api.ChangeUndo, error) {
	if changes.Objects() == 0 {
		return api.ChangePlan{Name: changes.Name, Items: []api.ChangePlanItem{}},
			api.ChangeUndo{NotRestored: []api.ChangeNotRestored{}}, nil
	}
	return s.changes().PlanChanges(ctx, tenantID, changes)
}

// PreviewRelease plans the offered release with the rights of the caller and
// marks where a local change is in the way. It changes nothing.
func (s *Service) PreviewRelease(ctx context.Context, tenantID, id string, req PreviewRequest) (Preview, error) {
	p, err := s.planned(ctx, tenantID, id, req.Keep, req.PutBack)
	if err != nil {
		return Preview{}, err
	}
	plan, undo, err := s.plan(ctx, tenantID, p.changes)
	if err != nil {
		return Preview{}, err
	}
	out := Preview{Action: p.center.Offer.Action, ReleaseID: p.release.ID, ReleaseNumber: p.release.Number, ReleaseName: p.release.Name,
		Plan: plan, Exempted: append([]Ref{}, p.exempted...), NotRestored: undo.NotRestored, Conflicts: []Conflict{}}
	if p.changes.Policy != nil {
		out.PolicyModule = p.changes.Policy.Module
	}
	if out.Action != ActionFollow {
		return out, nil
	}
	local, err := s.localChanges(ctx, tenantID, p)
	if err != nil {
		return Preview{}, err
	}
	for _, item := range plan.Items {
		if item.Action != api.ChangeUpdate {
			continue
		}
		why := "This installation holds something else here. Applying replaces it."
		if number := local[refOfState(item.Kind, item.Key)]; number > 0 {
			why = "Somebody changed this here after release " + strconv.Itoa(number) + " was applied. Applying replaces the local change."
		}
		out.Conflicts = append(out.Conflicts, Conflict{Kind: item.Kind, Key: item.Key, Why: why})
	}
	return out, nil
}

// localChanges maps each object that was changed here since a release was
// applied to the number of that release.
func (s *Service) localChanges(ctx context.Context, tenantID string, p planned) (map[Ref]int, error) {
	out := map[Ref]int{}
	for _, earlier := range p.center.History {
		differs, err := s.differing(ctx, tenantID, earlier.ChangeSet)
		if err != nil {
			return nil, err
		}
		for _, ref := range refsOf(earlier.ChangeSet) {
			delete(out, ref)
		}
		for _, ref := range differs {
			out[ref] = earlier.Number
		}
	}
	return out, nil
}

// ApplyRequest applies the offered release as it was previewed.
type ApplyRequest struct {
	PlanDigest string `json:"plan_digest"`
	Keep       []Keep `json:"keep,omitempty"`
	PutBack    []Ref  `json:"put_back,omitempty"`
}

// ApplyRelease applies, or takes back, the offered release through this
// installation's change sets and with the rights of the caller. What it replaces
// is recorded before anything is written, so that a stop in the middle loses
// nothing and the same apply can be run again.
func (s *Service) ApplyRelease(ctx context.Context, tenantID, id, by string, req ApplyRequest) (*Center, error) {
	keep := make([]Ref, 0, len(req.Keep))
	for _, k := range req.Keep {
		keep = append(keep, k.ref())
	}
	p, err := s.planned(ctx, tenantID, id, keep, req.PutBack)
	if err != nil {
		return nil, err
	}
	follow := p.center.Offer.Action == ActionFollow
	if follow && !s.licensed() && (p.center.State == StateOffered || p.center.State == StateRefused) {
		return nil, refuseAs(http.StatusForbidden, "%s", lapsed)
	}
	exemptions := make([]*Exemption, 0, len(req.Keep))
	for _, k := range req.Keep {
		if !follow {
			return nil, refuse("A take back keeps nothing as it is.")
		}
		e, err := s.newExemption(uuid.NewString(), id, by, k)
		if err != nil {
			return nil, err
		}
		exemptions = append(exemptions, e)
	}
	plan, undo, err := s.plan(ctx, tenantID, p.changes)
	if err != nil {
		return nil, err
	}
	if p.changes.Objects() > 0 && plan.PlanDigest != strings.TrimSpace(req.PlanDigest) {
		return nil, refuseAs(http.StatusConflict, "This installation or the offer changed after the preview. Preview again, then apply.")
	}
	sequence := p.center.Offer.Sequence
	started, err := s.startApply(ctx, tenantID, id, sequence, by, p, undo, exemptions)
	if err != nil {
		return started, err
	}
	var items []Item
	state, why := StateApplied, ""
	if p.changes.Objects() > 0 {
		result, err := s.changes().ApplyChanges(ctx, tenantID, api.ChangeApplyRequest{ChangeSet: p.changes, PlanDigest: plan.PlanDigest})
		if err != nil {
			state, why = StateFailed, api.ErrorDetail(err)
			if why == "" {
				why = "This installation could not apply the release. Preview it to see why."
			}
		}
		items, state, why = outcome(result, state, why)
	}
	return s.amend(ctx, tenantID, id, func(_ context.Context, _ pgx.Tx, c *Center) (string, error) {
		if c.Offer == nil || c.Offer.Sequence != sequence || c.EndedAt != nil {
			// A newer offer arrived meanwhile; what was written stays recorded above.
			return "", nil
		}
		c.State, c.Why, c.Items = state, why, items
		if follow {
			forgetUncreated(c.applied(), items)
		}
		if state == StateApplied {
			c.Drift = nil
			if !follow {
				c.State = StateTakenBack
				c.History = c.History[:max(len(c.History)-1, 0)]
			}
		}
		return EventApplyFinished, nil
	})
}

// forgetUncreated drops from what a take back would leave the objects that could
// not be created at all.
func forgetUncreated(top *Applied, items []Item) {
	if top == nil {
		return
	}
	failed := map[Ref]bool{}
	for _, item := range items {
		if item.Outcome == api.BaselineFailed {
			failed[refOfState(item.Kind, item.Key)] = true
		}
	}
	top.NotRestored = slices.DeleteFunc(top.NotRestored, func(n api.ChangeNotRestored) bool { return failed[refOfState(n.Kind, n.Key)] })
}

// startApply records that applying began, what it will replace and the
// exemptions for what stays.
func (s *Service) startApply(ctx context.Context, tenantID, id string, sequence int64, by string, p planned, undo api.ChangeUndo, exemptions []*Exemption) (*Center, error) {
	var out *Center
	err := s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		c, err := oneTx[*Center](ctx, tx, tenantID, kindCenter, id)
		if err != nil {
			return nil, err
		}
		out = c
		if c.Offer == nil || c.Offer.Sequence != sequence || c.EndedAt != nil {
			return nil, refuseAs(http.StatusConflict, "The offer changed after the preview. Preview again, then apply.")
		}
		var made []pending
		for _, e := range exemptions {
			made = append(made, event(EventExemptionMade, e))
		}
		if c.Offer.Action == ActionFollow {
			if top := c.applied(); top == nil || top.ReleaseID != p.release.ID {
				c.History = append(c.History, Applied{ReleaseID: p.release.ID, Number: p.release.Number, Name: p.release.Name,
					ChangeSet: p.release.ChangeSet, Undo: undo.Rollback, NotRestored: undo.NotRestored, At: s.now(), By: by})
			} else {
				// A second attempt keeps what the first one found before it wrote.
				created := map[Ref]bool{}
				for _, n := range top.NotRestored {
					created[refOfState(n.Kind, n.Key)] = true
				}
				top.Undo = merge(top.Undo, only(undo.Rollback, func(r Ref) bool { return !created[r] }))
				held := map[Ref]bool{}
				for _, r := range refsOf(top.Undo) {
					held[r] = true
				}
				for _, n := range undo.NotRestored {
					if ref := refOfState(n.Kind, n.Key); !created[ref] && !held[ref] {
						top.NotRestored = append(top.NotRestored, n)
					}
				}
			}
		}
		c.State, c.Why, c.Items = StateApplying, "", nil
		return append(made, event(EventApplyStarted, c)), nil
	})
	return out, err
}

// outcome reads how each object went.
func outcome(result api.ChangeApplication, state, why string) ([]Item, string, string) {
	var items []Item
	wrote, failed, pending := 0, 0, 0
	for _, r := range result.Results {
		item := Item{Kind: r.Kind, Key: r.Key, Outcome: r.Outcome, Error: r.Error}
		switch {
		case r.ApprovalRequestID != "":
			pending++
		case r.Outcome == api.BaselineFailed || !r.Verified:
			failed++
			if item.Error == "" {
				item.Error = "It does not read back as the release says."
			}
		case r.Outcome != api.BaselineUnchanged:
			wrote++
		}
		items = append(items, item)
	}
	switch {
	case failed > 0 && failed < len(items):
		return items, StatePartial, strconv.Itoa(failed) + " of " + strconv.Itoa(len(items)) + " settings could not be applied."
	case failed > 0:
		return items, StateFailed, "No setting of the release could be applied."
	case pending > 0:
		return items, StatePending, "Waiting for a second person to approve. After the approval, preview and apply again."
	}
	return items, state, why
}
