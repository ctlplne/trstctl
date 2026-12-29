// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"errors"
	"fmt"
	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

type upgradeCampaignBody struct {
	TargetVersion string `json:"target_version"`
	// Artifacts turns the campaign from observe-only into a rollout that
	// DISPATCHES: one downloadable build per platform, each pinned by its
	// sha256. Omitted = observe-only, the pre-dispatch behavior.
	Artifacts []fleet.Artifact `json:"artifacts,omitempty"`
	// SoakSeconds keeps a verified ring under observation for this long before
	// the next ring is dispatched (A70). Zero, the default, advances at once.
	SoakSeconds int `json:"soak_seconds,omitempty"`
	// Release opens the campaign with the official builds that this control
	// plane serves; it names the target release and needs no artifacts.
	Release string `json:"release,omitempty"`
	// BatchSize limits how many machines change at once; Windows limits when.
	BatchSize int            `json:"batch_size,omitempty"`
	Windows   []fleet.Window `json:"maintenance_windows,omitempty"`
	// GoBack ends the current campaign and returns the fleet to the release it
	// came from. ExpectedRevision names the reviewed campaign.
	GoBack           bool   `json:"go_back,omitempty"`
	ExpectedRevision string `json:"expected_revision,omitempty"`
}

type ringAssignBody struct {
	AgentID string `json:"agent_id"`
	Ring    string `json:"ring"`
}

type upgradeCampaignResponse struct {
	ReviewRevision string `json:"review_revision,omitempty"`
	ID             string `json:"id,omitempty"`
	TargetVersion  string `json:"target_version,omitempty"`
	// Active distinguishes "no campaign has ever run" from "one is running".
	Active bool   `json:"active"`
	Status string `json:"status,omitempty"`
	// CurrentRing and HaltedAtRing are both served: an operator needs to know
	// where a resume would restart, which is the halted ring and not the next.
	CurrentRing  string `json:"current_ring,omitempty"`
	HaltedAtRing string `json:"halted_at_ring,omitempty"`
	// Reason explains a halt. "halted" alone sends somebody to read logs.
	Reason string `json:"reason,omitempty"`
	// Rings and Versions are the fleet's shape. Unassigned is a key in Rings
	// and is never folded into broad.
	Rings    map[string]int `json:"rings"`
	Versions map[string]int `json:"versions"`
	// ObserveOnly says whether this campaign merely gates (no artifacts were
	// published) or dispatches agent.upgrade jobs itself. Served so the
	// console can say which one the operator actually started — a gating
	// campaign that looks like a pushing one reads as a rollout that hangs.
	ObserveOnly bool `json:"observe_only"`
	// DispatchedRing and DispatchRound describe the live dispatch state:
	// which ring currently holds jobs and how many rounds have been sent.
	DispatchedRing string `json:"dispatched_ring,omitempty"`
	DispatchRound  int    `json:"dispatch_round,omitempty"`
	// SoakSeconds is the campaign's per-ring soak window; the reason says when
	// a soaking ring may advance.
	SoakSeconds int `json:"soak_seconds"`
	// FunctionalChecks summarizes the post-upgrade self-checks (A71) of the
	// live dispatch round (or the current ring, observe-only): an agent on the
	// target build is verified only once its check passed.
	FunctionalChecks *store.AgentSelfCheckSummary `json:"functional_checks,omitempty"`
	// BatchSize, Windows and PreviousVersion are the campaign's pacing and
	// what going back returns to.
	BatchSize       int            `json:"batch_size,omitempty"`
	Windows         []fleet.Window `json:"maintenance_windows,omitempty"`
	PreviousVersion string         `json:"previous_version,omitempty"`
	// Releases are the official releases this control plane can roll out.
	Releases []string `json:"releases"`
	// Machines counts the ringed machines by state; Holding names those that
	// are not on the target release, with the reason, bounded.
	Machines map[string]int       `json:"machines,omitempty"`
	Holding  []upgradeHeldMachine `json:"holding,omitempty"`
	// HoldingTotal counts every machine that the holding filter matches, of
	// which holding is one page.
	HoldingTotal int    `json:"holding_total,omitempty"`
	Guidance     string `json:"guidance"`
}

// maxHeldMachines bounds the list in one answer; the counts cover everybody.
const maxHeldMachines = 200

// holdingPage is the part of the list of machines that one answer carries.
type holdingPage struct {
	state         string
	offset, limit int
}

func requestedHoldingPage(q url.Values) (holdingPage, error) {
	page := holdingPage{state: q.Get("holding_state"), limit: maxHeldMachines}
	if page.state != "" && !slices.Contains(fleet.MachineStates, fleet.MachineState(page.state)) {
		return page, errStatus(http.StatusBadRequest, "holding_state is not a machine state.")
	}
	for _, field := range []struct {
		name       string
		into       *int
		least, top int
	}{{"holding_offset", &page.offset, 0, math.MaxInt32}, {"holding_limit", &page.limit, 1, maxHeldMachines}} {
		if !q.Has(field.name) {
			continue
		}
		n, err := strconv.Atoi(q.Get(field.name))
		if err != nil || n < field.least || n > field.top {
			return page, errStatus(http.StatusBadRequest, fmt.Sprintf("%s must be a number from %d to %d.", field.name, field.least, field.top))
		}
		*field.into = n
	}
	return page, nil
}

type upgradeHeldMachine struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
	Ring    string `json:"ring"`
	Version string `json:"version"`
	State   string `json:"state"`
	Reason  string `json:"reason,omitempty"`
	// SelfHealing is false for an agent too old to take a bad build back.
	SelfHealing bool `json:"self_healing"`
}

const upgradeGuidance = "A staged rollout halts AUTOMATICALLY when a ring fails: one unhealthy " +
	"agent is enough, and so is silence — an agent that took an upgrade and stopped answering is " +
	"the most likely shape of a bad build, so it is never scored as a success. An agent that came " +
	"back on the target build is verified only once it passed the functional self-check queued " +
	"for it (its exec profile still resolves, its plugins loaded, it claims and signs over the " +
	"channel); a failed check halts the ring too. Resuming restarts " +
	"at the ring that halted, not past it; skipping ahead would leave the agents whose failure " +
	"stopped the rollout on the broken build while the campaign reported success. Pause gates " +
	"dispatch, not just the button. An empty ring halts too: an unassigned canary proves nothing, " +
	"and advancing through it would skip the stage whose failure is supposed to stop the rollout."

func (a *API) getUpgradeCampaign(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	page, err := requestedHoldingPage(r.URL.Query())
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.serveUpgradeReview(w, r.Context(), tenantID, a.store, page)
}

type upgradeReviewReader interface {
	AgentRingCounts(context.Context, string) (map[string]int, error)
	AgentVersionHistogram(context.Context, string) (map[string]int, error)
	LatestAgentUpgradeCampaign(context.Context, string) (store.AgentUpgradeCampaign, bool, error)
	AgentSelfCheckSummaryByPrefix(context.Context, string, string) (store.AgentSelfCheckSummary, error)
	AgentUpgradeMachines(context.Context, string, string) ([]store.UpgradeMachine, error)
}

func (a *API) serveUpgradeReview(w http.ResponseWriter, ctx context.Context, tenantID string, reader upgradeReviewReader, page holdingPage) {
	// Missing statistics are not an empty fleet. Do not issue a review
	// revision over a partial read that could hide a failed ring.
	rings, err := reader.AgentRingCounts(ctx, tenantID)
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "Agent rollout ring counts are unavailable. Refresh before acting."))
		return
	}
	versions, err := reader.AgentVersionHistogram(ctx, tenantID)
	if err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "Agent rollout version counts are unavailable. Refresh before acting."))
		return
	}
	out := upgradeCampaignResponse{Guidance: upgradeGuidance, Rings: rings, Versions: versions, Releases: a.agentReleases.Versions()}
	if out.Releases == nil {
		out.Releases = []string{}
	}
	c, found, err := reader.LatestAgentUpgradeCampaign(ctx, tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	// A finished campaign stays visible while machines still have to return to it.
	active := found && c.Status != fleet.StateComplete && c.Status != fleet.StateCancelled
	if found && c.Status != fleet.StateCancelled {
		if err := describeMachines(ctx, reader, tenantID, c, page, &out); err != nil {
			a.writeError(w, errStatus(http.StatusServiceUnavailable, "Agent rollout machine states are unavailable. Refresh before acting."))
			return
		}
		out.PreviousVersion = c.PreviousVersion
	}
	if active {
		out.Active = true
		out.ReviewRevision = orchestrator.AgentUpgradeReview(c)
		out.ID, out.TargetVersion, out.Status = c.ID, c.TargetVersion, c.Status
		out.CurrentRing, out.HaltedAtRing, out.Reason = c.CurrentRing, c.HaltedAtRing, c.Reason
		out.ObserveOnly = len(c.ArtifactsJSON) == 0
		out.DispatchedRing, out.DispatchRound = c.DispatchedRing, c.DispatchRound
		out.SoakSeconds = c.SoakSeconds
		out.BatchSize = c.BatchSize
		if len(c.WindowsJSON) > 0 {
			if err := json.Unmarshal(c.WindowsJSON, &out.Windows); err != nil {
				a.writeError(w, err)
				return
			}
		}
		if prefix := selfCheckPrefixForCampaign(c); prefix != "" {
			summary, err := reader.AgentSelfCheckSummaryByPrefix(ctx, tenantID, prefix)
			if err != nil {
				a.writeError(w, errStatus(http.StatusServiceUnavailable, "Agent rollout functional checks are unavailable. Refresh before acting."))
				return
			}
			out.FunctionalChecks = &summary
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

// describeMachines counts the campaign's machines, judged the same way the
// sweep judges them, and lists the ones that are not on the target release:
// what needs a look first, then by name.
func describeMachines(ctx context.Context, reader upgradeReviewReader, tenantID string, c store.AgentUpgradeCampaign, page holdingPage, out *upgradeCampaignResponse) error {
	rows, err := reader.AgentUpgradeMachines(ctx, tenantID, c.ID)
	if err != nil {
		return err
	}
	quiet := time.Now().UTC().Add(-fleet.VerifyGrace)
	out.Machines = map[string]int{}
	var holding []fleet.Standing
	for _, m := range orchestrator.UpgradeMachines(c, rows, quiet) {
		s := fleet.Classify(m, c.TargetVersion, quiet)
		out.Machines[string(s.State)]++
		if s.State != fleet.MachineUpgraded && (page.state == "" || page.state == string(s.State)) {
			holding = append(holding, s)
		}
	}
	slices.SortFunc(holding, func(x, y fleet.Standing) int {
		return cmp.Or(cmp.Compare(slices.Index(fleet.MachineStates, x.State), slices.Index(fleet.MachineStates, y.State)),
			strings.Compare(x.Name, y.Name), strings.Compare(x.ID, y.ID))
	})
	out.HoldingTotal = len(holding)
	holding = holding[min(page.offset, len(holding)):]
	for _, s := range holding[:min(page.limit, len(holding))] {
		held := upgradeHeldMachine{AgentID: s.ID, Name: s.Name, Ring: string(s.Ring), Version: s.Version,
			State: string(s.State), Reason: s.Reason, SelfHealing: s.Ready != nil}
		if s.Ready == nil && held.Reason == "" {
			held.Reason = "an older agent: it cannot return to its previous release by itself"
		}
		out.Holding = append(out.Holding, held)
	}
	return nil
}

// upgradePublisherKeys is what a campaign's builds must be signed by.
func (a *API) upgradePublisherKeys() [][]byte {
	if len(a.agentUpgradePublisherKey) > 0 {
		return [][]byte{a.agentUpgradePublisherKey}
	}
	return fleet.OfficialPublisherKeys()
}

// releaseArtifacts are an official release's builds, served under the address
// this request came to. An agent fetches them from the address it enrolls at.
func (a *API) releaseArtifacts(r *http.Request, release string) ([]fleet.Artifact, error) {
	if err := a.agentReleases.Check(release, a.upgradePublisherKeys()); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, a.missingRelease(http.StatusNotFound, release)
		}
		return nil, errWithStatus(http.StatusUnprocessableEntity, err)
	}
	m, err := a.agentReleases.Manifest(release)
	if err != nil {
		return nil, err
	}
	scheme := "https"
	if r.TLS == nil && r.Header.Get("X-Forwarded-Proto") != "https" {
		scheme = "http"
	}
	return m.CampaignArtifacts(scheme + "://" + r.Host), nil
}

// missingRelease says which download holds a release that is not here, and
// where to unpack it. A package upgrade takes the older builds away.
func (a *API) missingRelease(status int, release string) error {
	folder := fleet.PackagedReleasesDir
	if len(a.agentReleases) > 0 {
		folder = a.agentReleases[0]
	}
	return errStatus(status, "This control plane does not hold release "+release+". Download "+fleet.ArchiveName(release)+
		" from that release, unpack it into "+folder+" on the control plane, and try again.")
}

// goBack turns the request into a rollout that returns to the release the fleet
// came from, with the builds of that release. It returns the step that ends the
// current rollout, which runs once the new one is found to be in order.
func (a *API) goBack(r *http.Request, ctx context.Context, tenantID string, body *upgradeCampaignBody) (string, func() error, error) {
	c, found, err := a.store.LatestAgentUpgradeCampaign(ctx, tenantID)
	if err != nil {
		return "", nil, err
	}
	if !found || c.Status == fleet.StateCancelled {
		return "", nil, errStatus(http.StatusNotFound, "There is no rollout to go back from.")
	}
	if body.ExpectedRevision != "" && body.ExpectedRevision != orchestrator.AgentUpgradeReview(c) {
		return "", nil, errStatusFrom(http.StatusConflict, orchestrator.ErrAgentUpgradeCampaignChanged)
	}
	if body.TargetVersion == "" {
		body.TargetVersion = cmp.Or(body.Release, c.PreviousVersion)
	}
	if body.TargetVersion == "" {
		return "", nil, errStatus(http.StatusConflict, "The rollout recorded no earlier release. Name one in target_version.")
	}
	if err := a.goBackBuilds(ctx, tenantID, c, body); err != nil {
		return "", nil, err
	}
	if body.BatchSize == 0 {
		body.BatchSize = c.BatchSize
	}
	if len(body.Windows) == 0 && len(c.WindowsJSON) > 0 {
		if err := json.Unmarshal(c.WindowsJSON, &body.Windows); err != nil {
			return "", nil, err
		}
	}
	end := func() error {
		if c.Status == fleet.StateComplete {
			return nil
		}
		d := fleet.Decision{NextState: fleet.StateCancelled, NextRing: fleet.Ring(c.CurrentRing),
			Reason: "Ended by " + principalSubject(ctx) + " to go back to " + body.TargetVersion + "."}
		if err := a.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c, d, ""); err != nil {
			return errStatusFrom(http.StatusConflict, err)
		}
		return nil
	}
	return c.TargetVersion, end, nil
}

// goBackBuilds names the builds of the release to return to, for a rollout that
// delivered builds and a request that brings none. A release that this control
// plane served and no longer holds is asked for by name: its recorded addresses
// would answer 404.
func (a *API) goBackBuilds(ctx context.Context, tenantID string, c store.AgentUpgradeCampaign, body *upgradeCampaignBody) error {
	if len(body.Artifacts) > 0 || len(c.ArtifactsJSON) == 0 || body.Release != "" {
		return nil
	}
	if _, err := a.agentReleases.Manifest(body.TargetVersion); err == nil {
		body.Release = body.TargetVersion
		return nil
	}
	recorded, err := a.store.AgentUpgradeArtifactsFor(ctx, tenantID, body.TargetVersion)
	if err != nil {
		return err
	}
	elsewhere := slices.ContainsFunc(recorded, func(artifact fleet.Artifact) bool {
		u, err := url.Parse(artifact.URL)
		return err == nil && !strings.HasPrefix(u.Path, fleet.ReleasePath)
	})
	if !elsewhere {
		return a.missingRelease(http.StatusConflict, body.TargetVersion)
	}
	body.Artifacts = recorded
	return nil
}

func (a *API) openUpgradeCampaign(w http.ResponseWriter, r *http.Request) {
	if err := a.checkUpgradeAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body upgradeCampaignBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		pace := orchestrator.UpgradePacing{}
		endCurrent := func() error { return nil }
		if body.GoBack {
			leaving, end, err := a.goBack(r, ctx, tenantID, &body)
			if err != nil {
				return 0, nil, err
			}
			pace.Leaving, endCurrent = leaving, end
		}
		if body.Release != "" {
			if len(body.Artifacts) > 0 || (body.TargetVersion != "" && body.TargetVersion != body.Release) {
				return 0, nil, errStatus(http.StatusBadRequest, "release names the target release and its builds; send no artifacts and no other target_version")
			}
			artifacts, err := a.releaseArtifacts(r, body.Release)
			if err != nil {
				return 0, nil, err
			}
			body.TargetVersion, body.Artifacts = body.Release, artifacts
		}
		if err := fleet.ValidatePacing(body.BatchSize, body.Windows); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := fleet.ValidateArtifacts(body.Artifacts); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		// A68: with a publisher key pinned, the digest pin alone is refused.
		if err := fleet.ValidateArtifactSignatures(body.Artifacts, body.TargetVersion, a.upgradePublisherKeys()...); err != nil {
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		if err := fleet.ValidateSoak(body.SoakSeconds); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := endCurrent(); err != nil {
			return 0, nil, err
		}
		pace.BatchSize, pace.Windows = body.BatchSize, body.Windows
		c, err := a.orch.OpenAgentUpgradeCampaign(ctx, tenantID, body.TargetVersion, principalSubject(ctx), body.Artifacts, body.SoakSeconds, pace)
		if err != nil {
			var active *orchestrator.AgentUpgradeCampaignActiveError
			if errors.As(err, &active) {
				return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf("a campaign is already active for this tenant (id %s, target %s); finish, halt, or cancel it before starting another", active.ActiveID, active.TargetVersion))
			}
			return 0, nil, err
		}
		return http.StatusCreated, upgradeCampaignResponse{
			ID: c.ID, TargetVersion: c.TargetVersion, Active: true, Status: c.Status,
			ObserveOnly: len(body.Artifacts) == 0,
			SoakSeconds: body.SoakSeconds, BatchSize: body.BatchSize, Windows: body.Windows, Releases: []string{},
			Rings: map[string]int{}, Versions: map[string]int{}, Guidance: upgradeGuidance,
		}, nil
	})
}

// A browser can switch operator or tenant between review and submit. Check
// both before the recorder can return an earlier operator's response.
func (a *API) checkUpgradeAccount(r *http.Request) error {
	if _, err := r.Cookie(a.browserSessionCookieName()); err == nil && len(r.Header.Values("X-Trstctl-Expected-Subject")) == 0 {
		return errStatus(http.StatusConflict, "Reload the console and review the rollout with the original account.")
	}
	return a.checkReviewedAccount(r)
}

func (a *API) reviewedUpgradeRevision(r *http.Request) (string, error) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return "", errStatus(http.StatusBadRequest, "Invalid rollout revision query.")
	}
	revisions, supplied := values["expected_revision"]
	if !supplied {
		if _, err := r.Cookie(a.browserSessionCookieName()); err == nil {
			return "", errStatus(http.StatusConflict, "Reload the campaign and review it before changing the rollout.")
		}
		return "", nil
	}
	if len(revisions) != 1 || len(revisions[0]) != 64 {
		return "", errStatus(http.StatusBadRequest, "Supply one expected_revision from the active rollout.")
	}
	if _, err := hex.DecodeString(revisions[0]); err != nil {
		return "", errStatus(http.StatusBadRequest, "Invalid expected_revision.")
	}
	return revisions[0], nil
}

// campaignControl handles pause and resume through one constructor, so the
// state rules cannot be enforced on one verb and forgotten on the other.
func (a *API) campaignControl(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := a.checkUpgradeAccount(r); err != nil {
			a.writeError(w, err)
			return
		}
		expected, err := a.reviewedUpgradeRevision(r)
		if err != nil {
			a.writeError(w, err)
			return
		}
		idem := r.Header.Get("Idempotency-Key")
		a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
			c, active, err := a.store.ActiveAgentUpgradeCampaign(ctx, tenantID)
			if err != nil {
				return 0, nil, err
			}
			if expected != "" && (!active || expected != orchestrator.AgentUpgradeReview(c)) {
				return 0, nil, errStatusFrom(http.StatusConflict, orchestrator.ErrAgentUpgradeCampaignChanged)
			}
			if !active {
				return 0, nil, errStatus(http.StatusNotFound, "no active upgrade campaign")
			}
			var d fleet.Decision
			at := fleet.Ring(c.CurrentRing)
			switch action {
			case "pause":
				if !fleet.CanDispatch(c.Status) {
					return 0, nil, errStatus(http.StatusConflict, "Only a pending or running rollout can be paused.")
				}
				// Preserve an empty ring when nothing has run. A pause is not
				// evidence that the canary started.
				d = fleet.Decision{NextState: fleet.StatePaused, NextRing: at, Reason: "Paused by " + principalSubject(ctx) + "."}
			case "cancel":
				d, err = fleet.Cancel(c.Status, c.DispatchRound > 0 || c.DispatchedRing != "")
				if err != nil {
					return 0, nil, errStatusFrom(http.StatusConflict, err)
				}
			case "resume":
				// A paused rollout may have advanced since an older halt. Use its
				// current ring. Old pre-dispatch pauses have no recorded ring yet.
				if c.Status == fleet.StateHalted && c.HaltedAtRing != "" {
					at = fleet.Ring(c.HaltedAtRing)
				}
				if c.Status == fleet.StatePaused && at == "" && c.DispatchRound == 0 && c.DispatchedRing == "" {
					// No recorded ring to resume. Only a fresh, explicit review
					// can authorize starting the first ring in this case.
					if expected == "" {
						return 0, nil, errStatus(http.StatusConflict, "No rollout ring has started. Review the paused campaign and supply expected_revision to start the canary.")
					}
					at = fleet.RingCanary
				}
				d, err = fleet.Resume(c.Status, at)
				if err != nil {
					return 0, nil, errStatusFrom(http.StatusConflict, err)
				}
			}
			if err := a.orch.AdvanceAgentUpgradeCampaign(ctx, tenantID, c, d, ""); err != nil {
				if errors.Is(err, orchestrator.ErrAgentUpgradeCampaignChanged) {
					return 0, nil, errStatusFrom(http.StatusConflict, err)
				}
				return 0, nil, err
			}
			return http.StatusOK, upgradeCampaignResponse{
				ID: c.ID, TargetVersion: c.TargetVersion, Active: d.NextState != fleet.StateCancelled, Status: d.NextState,
				ObserveOnly: len(c.ArtifactsJSON) == 0, SoakSeconds: c.SoakSeconds, DispatchRound: c.DispatchRound,
				CurrentRing: string(d.NextRing), HaltedAtRing: c.HaltedAtRing, Reason: d.Reason,
				Rings: map[string]int{}, Versions: map[string]int{}, Guidance: upgradeGuidance, Releases: []string{},
			}, nil
		})
	}
}

func (a *API) assignAgentRing(w http.ResponseWriter, r *http.Request) {
	if err := a.checkUpgradeAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body ringAssignBody
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if _, err := googleuuid.Parse(body.AgentID); err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "agent_id must be a UUID")
		}
		body.Ring = strings.TrimSpace(body.Ring)
		if err := a.orch.AssignAgentUpgradeRing(ctx, tenantID, body.AgentID, body.Ring); err != nil {
			if errors.Is(err, orchestrator.ErrAgentUpgradeRingUnknownAgent) {
				return 0, nil, errStatus(http.StatusNotFound, "agent not found")
			}
			return 0, nil, err
		}
		return http.StatusOK, map[string]string{"agent_id": body.AgentID, "ring": body.Ring}, nil
	})
}

type ringAutoAssignBody struct {
	// CanaryCount is how many unassigned agents become the canary (default 1).
	CanaryCount int `json:"canary_count,omitempty"`
	// EarlyPercent is the share of the remaining agents placed in the early
	// ring, rounded up so it is never empty (default 10, at most 90).
	EarlyPercent int `json:"early_percent,omitempty"`
}

type ringAutoAssignedAgent struct {
	AgentID string `json:"agent_id"`
	Name    string `json:"name"`
}

type ringAutoAssignment struct {
	Canary     []ringAutoAssignedAgent `json:"canary"`
	EarlyCount int                     `json:"early_count"`
	BroadCount int                     `json:"broad_count"`
	Assigned   int                     `json:"assigned"`
	// Rule says, in words, how the canary was chosen, so the operator can
	// disagree with it before starting the campaign.
	Rule string `json:"rule"`
}

const ringAutoAssignRule = "unassigned agents only; agents heartbeating within three intervals first, then longest enrolled, then by name; the first become the canary, the next share early, the rest broad; every ring keeps at least one agent"

// autoAssignAgentRings places every unassigned agent deterministically (A69).
func (a *API) autoAssignAgentRings(w http.ResponseWriter, r *http.Request) {
	if err := a.checkUpgradeAccount(r); err != nil {
		a.writeError(w, err)
		return
	}
	idem := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idem, func(ctx context.Context, tenantID string) (int, any, error) {
		var body ringAutoAssignBody
		if r.ContentLength != 0 {
			if err := decodeJSON(r, &body); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
		}
		plan, err := a.orch.AutoAssignAgentUpgradeRings(ctx, tenantID, body.CanaryCount, body.EarlyPercent)
		if err != nil {
			if errors.Is(err, fleet.ErrAutoRingsTooFew) {
				return 0, nil, errStatusFrom(http.StatusConflict, err)
			}
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		out := ringAutoAssignment{Canary: make([]ringAutoAssignedAgent, 0, len(plan.Canary)), EarlyCount: len(plan.Early), BroadCount: len(plan.Broad), Rule: ringAutoAssignRule}
		for _, c := range plan.Canary {
			out.Canary = append(out.Canary, ringAutoAssignedAgent{AgentID: c.AgentID, Name: c.Name})
		}
		out.Assigned = len(plan.Canary) + len(plan.Early) + len(plan.Broad)
		return http.StatusOK, out, nil
	})
}

// selfCheckPrefixForCampaign is the outbox-key prefix of the campaign's live
// functional checks (A71): the dispatch round's, or the current ring's for an
// observe-only campaign. It mirrors the keys the sweep derives.
func selfCheckPrefixForCampaign(c store.AgentUpgradeCampaign) string {
	if len(c.ArtifactsJSON) > 0 {
		if c.DispatchedRing == "" {
			return ""
		}
		return fmt.Sprintf("agent-upgrade:%s:%d:", c.ID, c.DispatchRound)
	}
	ring := c.CurrentRing
	if ring == "" {
		ring = string(fleet.Rings[0])
	}
	return fmt.Sprintf("agent-selfcheck:%s:%s:", c.ID, ring)
}
