// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

var idSpace = uuid.MustParse("5b7f2e11-9a0a-4f3e-8f6e-2d9c4a1b7e30")

// commandID names what a change creates, so that a change that is sent again
// after a stop in the middle makes the same thing and not a second one.
func commandID(tenantID string, r *http.Request) string {
	return uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+r.Method+" "+r.URL.Path+"\x00"+r.Header.Get("Idempotency-Key"))).String()
}

// apiError turns a failure into the answer a person reads.
func apiError(err error) error {
	var said refusal
	switch {
	case errors.As(err, &said):
		return api.ErrStatus(said.status, said.sentence)
	case errors.Is(err, ErrNotFound):
		return api.ErrStatus(http.StatusNotFound, "There is no such release, site, rollout, center or exemption.")
	}
	return err
}

// Page is a list answer.
type Page[T any] struct {
	Items []T `json:"items"`
}

// SiteView is one site as the center sees it: what it follows and, if it does
// not follow what is asked, why.
type SiteView struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	Reader        string              `json:"reader,omitempty"`
	EnrolledAt    time.Time           `json:"enrolled_at"`
	AskedRelease  int                 `json:"asked_release,omitempty"`
	AskedAction   string              `json:"asked_action"`
	Follows       int                 `json:"follows"`
	State         string              `json:"state"`
	Why           string              `json:"why,omitempty"`
	Kinds         []string            `json:"kinds"`
	HeardAt       *time.Time          `json:"heard_at,omitempty"`
	Drift         []Ref               `json:"drift"`
	Exemptions    []ReportedExemption `json:"exemptions"`
	FailedObjects []Item              `json:"failed_objects"`
}

// The states that a site view adds to what a site reports of itself.
const (
	siteNotAsked    = "not_asked"
	siteWaiting     = "waiting_for_stage"
	siteNeverHeard  = "not_heard_from"
	siteNotYet      = "not_applied_yet"
	siteHeld        = "held"
	siteLeftOut     = "left_out"
	siteEnded       = "ended"
	siteDrifted     = "drifted"
	siteUnaccounted = "exemption_ended"
	staleAfter      = 24 * time.Hour
)

// view says where a site stands and, in one sentence, why.
func (b board) view(site *Site, releases map[string]*Release, now time.Time) SiteView {
	out := SiteView{ID: site.ID, Name: site.Name, Reader: site.Reader, EnrolledAt: site.EnrolledAt, AskedAction: site.Offer.Action,
		State: siteNotAsked, Kinds: []string{}, HeardAt: site.HeardAt, Drift: []Ref{}, Exemptions: []ReportedExemption{}, FailedObjects: []Item{}}
	report := site.Report
	if report != nil {
		out.Follows, out.Kinds = report.Follows, append(out.Kinds, report.Kinds...)
		out.Drift, out.Exemptions = append(out.Drift, report.Drift...), append(out.Exemptions, report.Exemptions...)
		for _, item := range report.Items {
			if item.Error != "" {
				out.FailedObjects = append(out.FailedObjects, item)
			}
		}
	}
	var r *Rollout
	if site.Offer.RolloutID != "" {
		r = b.rollout(site.Offer.RolloutID)
	}
	if release := releases[site.Offer.ReleaseID]; release != nil {
		out.AskedRelease = release.Number
	}
	if report != nil && report.Ended {
		out.State, out.Why = siteEnded, "Its administrators ended taking part."
		return out
	}
	if r == nil {
		for _, later := range b.rollouts {
			if stage := later.stageOf(site.ID); stage > 0 {
				out.State, out.Why = siteWaiting, "It waits for stage "+strconv.Itoa(stage)+" to be opened."
				if later.leftOut(site.ID) {
					out.State, out.Why = siteLeftOut, "It was left out."
				}
				return out
			}
		}
		out.Why = "No release was brought to it."
		return out
	}
	if i := slices.IndexFunc(r.LeftOut, func(l LeftOut) bool { return l.SiteID == site.ID }); i >= 0 {
		out.State, out.Why = siteLeftOut, "Left out: "+r.LeftOut[i].Reason
		return out
	}
	switch {
	case report == nil:
		out.State, out.Why = siteNeverHeard, "Nothing has been heard from it. Check that it accepted this center and can reach it, or carry the files."
		return out
	case report.ReleaseID != site.Offer.ReleaseID || report.OfferSequence < site.OfferSequence:
		out.State, out.Why = siteNotYet, "It has not picked up the newest offer."
		if now.Sub(*site.HeardAt) > staleAfter {
			out.Why = "It has not been heard from for more than a day."
		}
	default:
		out.State, out.Why = report.State, report.Why
	}
	switch {
	case out.State == StateOffered || out.State == siteNotYet:
		if site.Offer.Action == ActionHold {
			out.State, out.Why = siteHeld, r.Why
		} else if out.State == StateOffered {
			out.Why = "It has the release and nobody has applied it yet."
		}
	case out.State == StateApplied && len(out.Drift) > 0:
		out.State, out.Why = siteDrifted, "Some local settings differ from the release."
	case out.State == StateApplied && slices.ContainsFunc(out.Exemptions, func(e ReportedExemption) bool { return e.Expired }):
		out.State, out.Why = siteUnaccounted, "An exemption has ended and was not closed."
	}
	return out
}

// SiteViews lists every site with what it follows and why.
func (s *Service) SiteViews(ctx context.Context, tenantID string) ([]SiteView, error) {
	sites, err := s.Sites(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	rollouts, err := s.Rollouts(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	releases, err := s.Releases(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	byID := map[string]*Release{}
	for _, r := range releases {
		byID[r.ID] = r
	}
	b := board{sites: sites, rollouts: rollouts}
	out := []SiteView{}
	for _, site := range sites {
		out = append(out, b.view(site, byID, s.now()))
	}
	slices.SortStableFunc(out, func(a, b SiteView) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// CenterView is one center as the site shows it, without the values it replaced.
type CenterView struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Fingerprint   string     `json:"key_fingerprint"`
	Kinds         []string   `json:"kinds"`
	URL           string     `json:"url,omitempty"`
	AcceptedBy    string     `json:"agreed_by"`
	AcceptedAt    time.Time  `json:"accepted_at"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	OfferAction   string     `json:"offer_action"`
	OfferNumber   int        `json:"offer_release,omitempty"`
	OfferName     string     `json:"offer_name,omitempty"`
	OfferMadeBy   string     `json:"created_by,omitempty"`
	OfferApproved string     `json:"approved_by,omitempty"`
	OfferKinds    []string   `json:"offer_kinds"`
	State         string     `json:"state"`
	Why           string     `json:"why,omitempty"`
	Follows       int        `json:"follows"`
	FollowsName   string     `json:"follows_name,omitempty"`
	Items         []Item     `json:"items"`
	Drift         []Ref      `json:"drift"`
	DriftSince    *time.Time `json:"drift_checked_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	// NotRestored is what a take back of the applied release would leave.
	NotRestored []api.ChangeNotRestored `json:"not_restored"`
}

func centerView(c *Center) CenterView {
	out := CenterView{ID: c.ID, Name: c.Name, Fingerprint: c.Fingerprint, Kinds: c.Kinds, URL: c.URL, AcceptedBy: c.AcceptedBy,
		AcceptedAt: c.AcceptedAt, EndedAt: c.EndedAt, OfferAction: ActionNone, OfferKinds: []string{}, State: c.State, Why: c.Why,
		Items: append([]Item{}, c.Items...), Drift: append([]Ref{}, c.Drift...), DriftSince: c.DriftCheckedAt, LastError: c.LastError,
		NotRestored: []api.ChangeNotRestored{}}
	if c.Offer != nil {
		out.OfferAction = c.Offer.Action
		if r := c.Offer.Release; r != nil {
			out.OfferNumber, out.OfferName, out.OfferMadeBy, out.OfferApproved, out.OfferKinds = r.Number, r.Name, r.CreatedBy, r.ApprovedBy, r.Kinds
		}
	}
	if top := c.applied(); top != nil {
		out.Follows, out.FollowsName = top.Number, top.Name
		out.NotRestored = append(out.NotRestored, top.NotRestored...)
	}
	return out
}

// ServePolicyFleet implements api.PolicyFleetService. The route has already
// checked the caller's permission; what a reader may see is read again here.
func (s *Service) ServePolicyFleet(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	ids := map[string]string{"id": "", "site": ""}
	for name := range ids {
		if raw := r.PathValue(name); raw != "" {
			parsed, err := uuid.Parse(raw)
			if err != nil {
				a.WriteError(w, apiError(ErrNotFound))
				return
			}
			ids[name] = parsed.String()
		}
	}
	id := ids["id"]
	ctx := r.Context()
	subject, err := api.AuthenticatedPrincipalSubject(ctx)
	if err != nil {
		a.WriteProblemUnauthorized(w)
		return
	}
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
	owners := a.Permits(r, tenantID, authz.OwnersRead)
	// Names of owners are records of their own; a reader without that right sees none.
	hideRelease := func(x *Release) *Release {
		if x != nil && !owners {
			x.ChangeSet.Owners = nil
		}
		return x
	}
	hideExemption := func(x *Exemption) *Exemption {
		if x != nil && !owners {
			x.AccountableOwner = ""
		}
		return x
	}
	caller := func() Caller {
		return Caller{Subject: subject, Manages: a.Permits(r, tenantID, authz.PolicyFleetManage)}
	}
	center := func(c *Center, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return centerView(c), nil
	}
	switch op {
	case "listPolicyReleases":
		out, err := s.Releases(ctx, tenantID)
		for _, x := range out {
			hideRelease(x)
		}
		read(Page[*Release]{Items: out}, err)
	case "getPolicyRelease":
		out, err := s.Release(ctx, tenantID, id)
		read(hideRelease(out), err)
	case "createPolicyRelease":
		var req DraftRequest
		if !decode(&req) {
			return
		}
		change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			out, err := s.Draft(ctx, tenantID, commandID(tenantID, r), subject, req)
			return hideRelease(out), err
		})
	case "publishPolicyRelease":
		var req ReasonRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			release, err := s.Publishable(ctx, tenantID, id, subject)
			if err != nil {
				return nil, err
			}
			if err := a.GovernChange(ctx, tenantID, subject, r.Header.Get("Idempotency-Key"), api.LicensedChange{
				Change: "policy_fleet.publish", ResourceKind: "policy_release", Action: "publish", ResourceID: id,
				Name: release.Name, From: ReleaseDraft, Reason: req.Reason, Statement: statement(release),
			}); err != nil {
				return nil, err
			}
			approver, err := s.approvedBy(ctx, tenantID, "policy_release", id, "publish", subject)
			if err != nil {
				return nil, err
			}
			out, err := s.Publish(ctx, tenantID, id, approver)
			return hideRelease(out), err
		})
	case "listPolicySites":
		out, err := s.SiteViews(ctx, tenantID)
		if !owners {
			for i := range out {
				for j := range out[i].Exemptions {
					out[i].Exemptions[j].AccountableOwner = ""
				}
			}
		}
		read(Page[SiteView]{Items: out}, err)
	case "enrollPolicySite":
		var req EnrollRequest
		if !decode(&req) {
			return
		}
		change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			site, err := s.Enroll(ctx, tenantID, subject, req)
			if err != nil {
				return nil, err
			}
			return s.Card(ctx, tenantID, site.ID)
		})
	case "getPolicySiteCard":
		read(s.Card(ctx, tenantID, id))
	case "removePolicySite":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			site, err := s.RemoveSite(ctx, tenantID, id)
			if err != nil {
				return nil, err
			}
			return SiteView{ID: site.ID, Name: site.Name, EnrolledAt: site.EnrolledAt, AskedAction: ActionNone, State: siteNotAsked,
				Kinds: []string{}, Drift: []Ref{}, Exemptions: []ReportedExemption{}, FailedObjects: []Item{}}, nil
		})
	case "getPolicyOffer":
		read(s.Offer(ctx, tenantID, id, caller()))
	case "submitPolicyReport":
		var req Signed
		if !decode(&req) {
			return
		}
		c := caller()
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			if _, err := s.ReceiveReport(ctx, tenantID, id, c, req); err != nil {
				return nil, err
			}
			return Received{Received: true}, nil
		})
	case "listPolicyRollouts":
		out, err := s.Rollouts(ctx, tenantID)
		read(Page[*Rollout]{Items: out}, err)
	case "startPolicyRollout":
		var req StartRequest
		if !decode(&req) {
			return
		}
		change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			return s.Start(ctx, tenantID, commandID(tenantID, r), subject, req)
		})
	case "advancePolicyRollout", "resumePolicyRollout":
		s.serveGoOn(a, w, r, op, id, subject, change)
	case "pausePolicyRollout":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return s.Pause(ctx, tenantID, id, subject)
		})
	case "leaveOutPolicySite":
		var req ReasonRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return s.LeaveOut(ctx, tenantID, id, ids["site"], req.Reason, subject)
		})
	case "takeBackPolicyRollout":
		var req TakeBackRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return s.TakeBack(ctx, tenantID, id, subject, req)
		})
	case "listPolicyCenters":
		all, err := s.Centers(ctx, tenantID)
		out := []CenterView{}
		for _, c := range all {
			out = append(out, centerView(c))
		}
		read(Page[CenterView]{Items: out}, err)
	case "acceptPolicyCenter":
		var req AcceptRequest
		if !decode(&req) {
			return
		}
		mayEgress := a.Permits(r, tenantID, authz.PrivateEgress)
		change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			defer clear(req.Token)
			return center(s.Accept(ctx, tenantID, subject, req, mayEgress))
		})
	case "setPolicyCenterKinds":
		var req KindsRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return center(s.SetKinds(ctx, tenantID, id, req.Kinds))
		})
	case "endPolicyCenter":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return center(s.End(ctx, tenantID, id)) })
	case "importPolicyOffer":
		var req Signed
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return center(s.Receive(ctx, tenantID, id, req))
		})
	case "checkPolicyCenter":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return center(s.Check(ctx, tenantID, id)) })
	case "exportPolicyReport":
		read(s.ReportNow(ctx, tenantID, id))
	case "previewPolicyRelease":
		var req PreviewRequest
		// No body keeps nothing as it is.
		if r.ContentLength != 0 && !decode(&req) {
			return
		}
		out, err := s.PreviewRelease(ctx, tenantID, id, req)
		if err == nil && out.PolicyModule != "" {
			switch {
			case !a.Permits(r, tenantID, authz.PolicyWrite):
				out.TryNote = "Trying the rule on past requests needs the permission policy:write."
			default:
				if tried, tryErr := a.TryRuleOnPast(r, tenantID, out.PolicyModule, 0); tryErr != nil {
					out.TryNote = "The rule could not be tried on past requests here: " + api.ErrorDetail(tryErr)
				} else {
					out.Try = tried
				}
			}
		}
		read(out, err)
	case "applyPolicyRelease":
		var req ApplyRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return center(s.ApplyRelease(ctx, tenantID, id, subject, req))
		})
	case "refusePolicyRelease":
		var req ReasonRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			return center(s.Refuse(ctx, tenantID, id, req.Reason, subject))
		})
	case "listPolicyExemptions":
		out, err := s.Exemptions(ctx, tenantID)
		for _, x := range out {
			hideExemption(x)
		}
		read(Page[*Exemption]{Items: out}, err)
	case "createPolicyExemption":
		var req ExemptionRequest
		if !decode(&req) {
			return
		}
		change(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			out, err := s.Exempt(ctx, tenantID, commandID(tenantID, r), subject, req)
			return hideExemption(out), err
		})
	case "closePolicyExemption":
		var req CloseRequest
		if !decode(&req) {
			return
		}
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			out, err := s.Close(ctx, tenantID, id, subject, req.Evidence)
			return hideExemption(out), err
		})
	default:
		a.WriteError(w, api.ErrStatus(http.StatusNotFound, "no such route"))
	}
}

// serveGoOn opens the next stage or resumes, after the approval that the
// installation asks for.
func (s *Service) serveGoOn(a *api.API, w http.ResponseWriter, r *http.Request, op, id, subject string,
	change func(int, func(context.Context, string) (any, error))) {
	var req ReasonRequest
	if err := api.DecodeJSONStrict(r, &req); err != nil {
		a.WriteError(w, api.ErrWithStatus(http.StatusBadRequest, err))
		return
	}
	change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
		advance := op == "advancePolicyRollout"
		var rollout *Rollout
		var err error
		if advance {
			rollout, err = s.Advanceable(ctx, tenantID, id)
		} else if err = s.writable(); err == nil {
			rollout, err = one[*Rollout](ctx, s, tenantID, kindRollout, id)
		}
		if err != nil {
			return nil, err
		}
		release, err := s.Release(ctx, tenantID, rollout.ReleaseID)
		if err != nil {
			return nil, err
		}
		action, sentence := "resume", "Let the open stages of release "+release.Name+" apply again."
		from := rollout.State + " " + strconv.Itoa(rollout.Stops) + " " + rollout.Why
		if advance {
			action = "advance"
			from = "stage " + strconv.Itoa(rollout.Open)
			sentence = "Open stage " + strconv.Itoa(rollout.Open+1) + " of " + strconv.Itoa(len(rollout.Stages)) + " for release " + release.Name + "."
		}
		if err := a.GovernChange(ctx, tenantID, subject, r.Header.Get("Idempotency-Key"), api.LicensedChange{
			Change: "policy_fleet." + action, ResourceKind: "policy_rollout", Action: action, ResourceID: id,
			Name: release.Name, From: from, Reason: req.Reason, Statement: []string{sentence},
		}); err != nil {
			return nil, err
		}
		if advance {
			return s.Advance(ctx, tenantID, id, rollout.Open)
		}
		return s.Resume(ctx, tenantID, id)
	})
}

// approvedBy names who approved the change, which is the requester where one
// person is enough.
func (s *Service) approvedBy(ctx context.Context, tenantID, resourceKind, id, action, requester string) (string, error) {
	request, err := s.Store.LatestOperationApprovalForResource(ctx, tenantID, resourceKind, id, action)
	if errors.Is(err, store.ErrApprovalRequestNotFound) {
		return requester, nil
	}
	if err != nil {
		return "", err
	}
	approvers, err := s.Store.OperationApprovalApprovers(ctx, tenantID, []string{request.ID})
	if err != nil {
		return "", err
	}
	if names := approvers[request.ID]; len(names) > 0 {
		return strings.Join(names, ", "), nil
	}
	return requester, nil
}

// ReasonRequest says why.
type ReasonRequest struct {
	Reason string `json:"reason"`
}

// KindsRequest names the kinds of settings that a center may offer.
type KindsRequest struct {
	Kinds []string `json:"kinds"`
}

// CloseRequest closes an exemption with its evidence.
type CloseRequest struct {
	Evidence string `json:"evidence"`
}

// Received answers a report.
type Received struct {
	Received bool `json:"received"`
}
