// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/custody"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// Ordered rollouts: the order in which a renewed certificate reaches several
// destinations, approved once, and the runs that go through it.

const orderedRolloutListLimit = 200

// OrderedRolloutAgents says what the agents of an order can do, and what a run
// waits for.
type OrderedRolloutAgents interface {
	// OrderedRolloutAgentGap says why an agent would never take a job of a kind,
	// or "".
	OrderedRolloutAgentGap(ctx context.Context, tenantID, agentID, kind string) (string, error)
	OrderedRolloutWaiting(ctx context.Context, tenantID string, plan orderedrollout.Plan, run orderedrollout.Run) ([]OrderedRolloutWaiting, error)
}

// WithOrderedRolloutAgents wires the answers about the agents of ordered
// rollouts.
func WithOrderedRolloutAgents(agents OrderedRolloutAgents) Option {
	return func(c *config) { c.orderedRolloutAgents = agents }
}

// OrderedRolloutWaiting is one place that a run waits for.
type OrderedRolloutWaiting struct {
	DestinationID string     `json:"destination_id"`
	Name          string     `json:"name"`
	Phase         string     `json:"phase,omitempty"`
	Agent         string     `json:"agent,omitempty"`
	Since         time.Time  `json:"since"`
	LastSeenAt    *time.Time `json:"agent_last_seen_at,omitempty"`
	Why           string     `json:"why"`
	LookAt        string     `json:"look_at"`
}

// withholdRolloutAgent takes the name and the state of an agent out of a waiting place, for a
// caller who may not read agents.
func withholdRolloutAgent(w *OrderedRolloutWaiting) {
	if w.Agent != "" && strings.Contains(w.Why+" "+w.LookAt, w.Agent) {
		w.Why = "the agent of this destination has not taken the job"
		w.LookAt = "which agent it is, and whether it reports, is shown to people with agents:read"
	}
	w.Agent, w.LastSeenAt = "", nil
}

type orderedRolloutDestinationRequest struct {
	TargetID      string `json:"target_id"`
	CopyKey       bool   `json:"copy_key,omitempty"`
	WindowAllowed bool   `json:"window_allowed,omitempty"`
	OwnerID       string `json:"owner_id,omitempty"`
}

type orderedRolloutStageRequest struct {
	Mode         string                             `json:"mode"`
	Together     bool                               `json:"together,omitempty"`
	Destinations []orderedRolloutDestinationRequest `json:"destinations"`
}

type orderedRolloutObserveRequest struct {
	AgentID    string `json:"agent_id"`
	Address    string `json:"address"`
	ServerName string `json:"server_name,omitempty"`
}

type orderedRolloutRequest struct {
	Name                     string                        `json:"name"`
	IdentityID               string                        `json:"identity_id"`
	Stages                   []orderedRolloutStageRequest  `json:"stages"`
	KeyHome                  string                        `json:"key_home,omitempty"`
	OverlapHours             *int                          `json:"overlap_hours,omitempty"`
	CompromiseOverlapMinutes *int                          `json:"compromise_overlap_minutes,omitempty"`
	RevokeOld                bool                          `json:"revoke_old,omitempty"`
	Observe                  *orderedRolloutObserveRequest `json:"observe,omitempty"`
	// Revision is the revision that a change was made from.
	Revision int    `json:"revision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type orderedRolloutReason struct {
	Reason string `json:"reason,omitempty"`
}

type orderedRolloutStartRequest struct {
	Reason string `json:"reason,omitempty"`
}

type orderedRolloutActRequest struct {
	// Sequence, when given, refuses the act if the run changed since it was read.
	Sequence      int    `json:"sequence,omitempty"`
	DestinationID string `json:"destination_id,omitempty"`
	UnitID        string `json:"unit_id,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

type orderedRolloutResponse struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	IdentityID string              `json:"identity_id"`
	Revision   int                 `json:"revision"`
	Status     string              `json:"status"`
	HeldWhy    string              `json:"held_why,omitempty"`
	Order      orderedrollout.Plan `json:"order"`
	Statement  []string            `json:"statement,omitempty"`
	NotReady   []string            `json:"not_ready,omitempty"`
	OpenRunID  string              `json:"open_run_id,omitempty"`
	CreatedAt  time.Time           `json:"created_at,omitzero"`
	UpdatedAt  time.Time           `json:"updated_at,omitzero"`
}

type orderedRolloutPreviewResponse struct {
	Order     orderedrollout.Plan `json:"order"`
	Statement []string            `json:"statement"`
	// NotReady says what a run would stop at today. It is no part of what is
	// approved.
	NotReady []string `json:"not_ready,omitempty"`
	// HostPermissions says, for each copy of the private key, what the key
	// home's administrator has to allow.
	HostPermissions []orderedRolloutPermission `json:"host_permissions,omitempty"`
}

type orderedRolloutRunDestination struct {
	TargetID string `json:"target_id"`
	Name     string `json:"name"`
	Mode     string `json:"mode"`
	Phase    string `json:"phase,omitempty"`
	State    string `json:"state,omitempty"`
	Why      string `json:"why,omitempty"`
}

type orderedRolloutRunResponse struct {
	ID             string                         `json:"id"`
	RolloutID      string                         `json:"rollout_id"`
	IdentityID     string                         `json:"identity_id"`
	Revision       int                            `json:"revision"`
	Sequence       int                            `json:"sequence"`
	Trigger        string                         `json:"trigger,omitempty"`
	Compromise     bool                           `json:"compromise,omitempty"`
	Step           string                         `json:"step"`
	Status         string                         `json:"status"`
	Why            string                         `json:"why,omitempty"`
	Next           string                         `json:"next,omitempty"`
	Traffic        string                         `json:"traffic,omitempty"`
	OldFingerprint string                         `json:"old_fingerprint,omitempty"`
	NewFingerprint string                         `json:"new_fingerprint,omitempty"`
	OverlapUntil   time.Time                      `json:"overlap_until,omitzero"`
	StartedAt      time.Time                      `json:"started_at"`
	ChangedAt      time.Time                      `json:"changed_at"`
	EndedAt        time.Time                      `json:"ended_at,omitzero"`
	Destinations   []orderedRolloutRunDestination `json:"destinations"`
	Units          []store.OrderedRolloutUnit     `json:"units"`
	LeftOut        []orderedrollout.LeftOutUnit   `json:"left_out,omitempty"`
	Probe          *orderedrollout.Probe          `json:"probe,omitempty"`
	KeyCopies      []store.OrderedRolloutKeyCopy  `json:"key_copies"`
	Waiting        []OrderedRolloutWaiting        `json:"waiting,omitempty"`
}

type orderedRolloutRecordResponse struct {
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

func (a *API) orderedRolloutRoutes() []route {
	id := []param{pathString("id", "rollout id")}
	runID := []param{pathString("id", "run id")}
	connectors := requiredTenantPermissions(authz.CertsRead)
	const runs = "/api/v1/ordered-rollout-runs/{id}"
	routes := []route{
		{method: "GET", path: "/api/v1/ordered-rollouts", opID: "listOrderedRollouts", summary: "List ordered rollouts", handler: a.listOrderedRollouts, resSchema: "OrderedRolloutList", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
		{method: "POST", path: "/api/v1/ordered-rollouts/preview", opID: "previewOrderedRollout", summary: "Check an order and show what an approver reads, without saving it", handler: a.previewOrderedRollout, reqSchema: "OrderedRolloutRequest", resSchema: "OrderedRolloutPreview", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
		{method: "POST", path: "/api/v1/ordered-rollouts", opID: "createOrderedRollout", summary: "Save the order in which a renewed certificate reaches its destinations; where a second person decides, the save waits for that approval", handler: a.createOrderedRollout, reqSchema: "OrderedRolloutRequest", resSchema: "OrderedRollout", successCode: "201", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/ordered-rollouts/{id}", opID: "getOrderedRollout", summary: "Show one ordered rollout", handler: a.getOrderedRollout, pathParams: id, resSchema: "OrderedRollout", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
		{method: "PUT", path: "/api/v1/ordered-rollouts/{id}", opID: "updateOrderedRollout", summary: "Change an ordered rollout; an open run keeps the order it started with", handler: a.updateOrderedRollout, pathParams: id, reqSchema: "OrderedRolloutRequest", resSchema: "OrderedRollout", successCode: "200", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "POST", path: "/api/v1/ordered-rollouts/{id}/end", opID: "endOrderedRollout", summary: "End an ordered rollout; its certificate is renewed at its own destination again", handler: a.endOrderedRollout, pathParams: id, reqSchema: "OrderedRolloutEndRequest", resSchema: "OrderedRollout", successCode: "200", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: "/api/v1/ordered-rollouts/{id}/runs", opID: "listOrderedRolloutRuns", summary: "List the runs of an ordered rollout, newest first", handler: a.listOrderedRolloutRuns, pathParams: id, resSchema: "OrderedRolloutRunList", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
		{method: "POST", path: "/api/v1/ordered-rollouts/{id}/runs", opID: "startOrderedRolloutRun", summary: "Renew the certificate now, through its order", handler: a.startOrderedRolloutRun, pathParams: id, reqSchema: "OrderedRolloutStartRequest", resSchema: "Identity", successCode: "202", mutation: true, perm: authz.IdentitiesWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)},
		{method: "GET", path: runs, opID: "getOrderedRolloutRun", summary: "Show one run with every destination and unit", handler: a.getOrderedRolloutRun, pathParams: runID, resSchema: "OrderedRolloutRun", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
		{method: "GET", path: runs + "/record", opID: "getOrderedRolloutRunRecord", summary: "Download the signed record of a run", handler: a.getOrderedRolloutRunRecord, pathParams: runID, resSchema: "OrderedRolloutRecord", successCode: "200", perm: authz.ConnectorsRead, alsoRequires: connectors},
	}
	for _, act := range []struct {
		path, op, summary string
		kind              orderedrollout.InputKind
	}{
		{"retry", "retryOrderedRolloutRun", "Try the stopped step of a run again", orderedrollout.InputRetry},
		{"leave-out", "leaveOutOrderedRolloutUnit", "Go on without one unit, with a reason", orderedrollout.InputLeaveOut},
		{"take-back", "takeBackOrderedRolloutRun", "Bring every destination back to the old certificate", orderedrollout.InputTakeBack},
		{"pause", "pauseOrderedRolloutRun", "Pause a run", orderedrollout.InputPause},
		{"resume", "resumeOrderedRolloutRun", "Let a paused run go on", orderedrollout.InputResume},
	} {
		routes = append(routes, route{method: "POST", path: runs + "/" + act.path, opID: act.op, summary: act.summary,
			handler: a.actOnOrderedRolloutRun(act.kind), pathParams: runID, reqSchema: "OrderedRolloutActRequest", resSchema: "OrderedRolloutRun",
			successCode: "200", mutation: true, perm: authz.ConnectorsWrite, alsoRequires: requiredTenantPermissions(authz.CertsIssue)})
	}
	return routes
}

func (a *API) orderedRolloutRead(w http.ResponseWriter, r *http.Request, read func(context.Context, string) (any, error)) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := read(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

func (a *API) savedOrderedRollout(ctx context.Context, tenantID, id string) (store.OrderedRollout, error) {
	saved, err := a.store.GetOrderedRollout(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return saved, errStatus(http.StatusNotFound, "ordered rollout not found")
	}
	return saved, err
}

func (a *API) orderedRolloutView(ctx context.Context, tenantID string, saved store.OrderedRollout) (orderedRolloutResponse, error) {
	out := orderedRolloutResponse{ID: saved.ID, Name: saved.Name, IdentityID: saved.IdentityID, Revision: saved.Revision,
		Status: saved.Status, HeldWhy: saved.HeldWhy, CreatedAt: saved.CreatedAt, UpdatedAt: saved.UpdatedAt}
	if err := json.Unmarshal(saved.Plan, &out.Order); err != nil {
		return out, err
	}
	out.Order = withoutDestinationConfig(out.Order)
	open, err := a.store.ListOrderedRolloutRuns(ctx, tenantID, saved.ID, true, 5)
	if err != nil {
		return out, err
	}
	for _, run := range open {
		if !orderedrollout.Step(run.Step).Over() {
			out.OpenRunID = run.ID
		}
	}
	return out, nil
}

// withoutDestinationConfig keeps destination settings where they are read and
// changed: at the destination.
func withoutDestinationConfig(plan orderedrollout.Plan) orderedrollout.Plan {
	stages := make([]orderedrollout.Stage, len(plan.Stages))
	for i, stage := range plan.Stages {
		stages[i] = stage
		stages[i].Destinations = append([]orderedrollout.Target(nil), stage.Destinations...)
		for j := range stages[i].Destinations {
			stages[i].Destinations[j].Config, stages[i].Destinations[j].CredentialRefs = nil, nil
		}
	}
	plan.Stages = stages
	return plan
}

func (a *API) listOrderedRollouts(w http.ResponseWriter, r *http.Request) {
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		rows, err := a.store.ListOrderedRollouts(ctx, tenantID, orderedRolloutListLimit)
		if err != nil {
			return nil, err
		}
		items := make([]orderedRolloutResponse, 0, len(rows))
		for _, row := range rows {
			item, err := a.orderedRolloutView(ctx, tenantID, row)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		return listResponse{Items: items}, nil
	})
}

func (a *API) getOrderedRollout(w http.ResponseWriter, r *http.Request) {
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		saved, err := a.savedOrderedRollout(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		return a.orderedRolloutView(ctx, tenantID, saved)
	})
}

// orderedRolloutDraft is an order that was looked up and checked, with the words
// that an approver reads.
type orderedRolloutDraft struct {
	plan      orderedrollout.Plan
	statement []string
	// notReady is beside the statement, and needs are what it is read from.
	notReady []string
	needs    []string
}

func (a *API) draftOrderedRollout(ctx context.Context, tenantID, id string, req orderedRolloutRequest) (orderedRolloutDraft, error) {
	bad := func(format string, args ...any) (orderedRolloutDraft, error) {
		return orderedRolloutDraft{}, errStatus(http.StatusBadRequest, fmt.Sprintf(format, args...))
	}
	identity, err := a.store.GetIdentity(ctx, tenantID, req.IdentityID)
	if _, parseErr := googleuuid.Parse(req.IdentityID); parseErr != nil || store.IsNotFound(err) {
		return bad("identity_id must name a certificate identity of this organization")
	}
	if err != nil {
		return orderedRolloutDraft{}, err
	}
	var attributes struct {
		Target string `json:"deployment_target_id"`
	}
	_ = json.Unmarshal(identity.Attributes, &attributes)
	plan := orderedrollout.Plan{ID: id, Name: strings.TrimSpace(req.Name), IdentityID: identity.ID, KeyHome: req.KeyHome,
		RevokeOld: req.RevokeOld, Overlap: orderedrollout.DefaultOverlap, CompromiseOverlap: 5 * time.Minute}
	if plan.KeyHome == "" {
		plan.KeyHome = attributes.Target
	}
	if attributes.Target == "" || plan.KeyHome != attributes.Target {
		return bad("the private key is made where this certificate is installed today: bind the certificate to that destination first, and name it in key_home or leave key_home out")
	}
	if req.OverlapHours != nil {
		plan.Overlap = time.Duration(*req.OverlapHours) * time.Hour
	}
	if req.CompromiseOverlapMinutes != nil {
		plan.CompromiseOverlap = time.Duration(*req.CompromiseOverlapMinutes) * time.Minute
	}
	plan.CompromiseOverlap = min(plan.CompromiseOverlap, plan.Overlap)
	agents := map[string]string{}
	for _, stage := range req.Stages {
		next := orderedrollout.Stage{Mode: orderedrollout.Mode(stage.Mode), Together: stage.Together}
		for _, wanted := range stage.Destinations {
			if _, err := googleuuid.Parse(wanted.TargetID); err != nil {
				return bad("target_id must be the UUID of a deployment destination")
			}
			target, err := a.store.GetDeploymentTarget(ctx, tenantID, wanted.TargetID)
			if store.IsNotFound(err) {
				return bad("destination %s does not exist", wanted.TargetID)
			}
			if err != nil {
				return orderedRolloutDraft{}, err
			}
			if !target.Enabled {
				return bad("destination %s is switched off", target.Name)
			}
			appliance := custody.TargetGeneratesKeyOnAppliance(target.Type, target.Config)
			if wanted.TargetID == plan.KeyHome && !appliance && !custody.TargetGeneratesKeyOnHost(target.Type, target.Config) {
				return bad("the key of an ordered rollout is made on the host or the appliance that serves it: set that for destination %s", target.Name)
			}
			agentID, role := "", "host"
			if !appliance {
				agentID, _ = a.store.ValidateHostTargetAssignment(ctx, tenantID, target.Type, target.Config)
			}
			if agentID == "" {
				role = "network"
				agentID, err = a.store.ValidateRelayTargetAssignment(ctx, tenantID, target.Type, target.Config)
				if err != nil || agentID == "" {
					return bad("name the agent that works on destination %s", target.Name)
				}
			}
			agent, err := a.store.GetAgent(ctx, tenantID, agentID)
			if err != nil {
				return bad("the agent of destination %s is not enrolled", target.Name)
			}
			agents[target.ID] = agent.Name
			if wanted.OwnerID != "" {
				if _, err := googleuuid.Parse(wanted.OwnerID); err != nil {
					return bad("owner_id of destination %s must be the UUID of an owner", target.Name)
				}
				owner, err := a.store.GetOwner(ctx, tenantID, wanted.OwnerID)
				if store.IsNotFound(err) {
					return bad("the owner named for destination %s does not exist", target.Name)
				}
				if err != nil {
					return orderedRolloutDraft{}, err
				}
				agents["owner:"+target.ID] = owner.Name
			}
			verify := struct {
				Address string `json:"verify_address"`
				Name    string `json:"verify_server_name"`
			}{}
			_ = json.Unmarshal(target.Config, &verify)
			next.Destinations = append(next.Destinations, orderedrollout.Target{TargetID: target.ID, TargetName: target.Name,
				TargetRevision: target.RevisionID, Connector: target.Type, Config: target.Config, AgentID: agentID, AgentRole: role,
				Copy: wanted.CopyKey, WindowAllowed: wanted.WindowAllowed, OwnerID: wanted.OwnerID, VerifyAddress: verify.Address, VerifyName: verify.Name})
		}
		plan.Stages = append(plan.Stages, next)
	}
	if req.Observe != nil {
		agent, err := a.store.GetAgent(ctx, tenantID, req.Observe.AgentID)
		if err != nil || req.Observe.Address == "" {
			return bad("observe names an enrolled agent and the address that clients use")
		}
		role := "network"
		if home, _, ok := plan.Destination(plan.KeyHome); ok && home.AgentID == agent.ID {
			role = home.AgentRole
		}
		agents["observe"] = agent.Name
		plan.Observe = &orderedrollout.Observe{AgentID: agent.ID, AgentRole: role, Address: req.Observe.Address, ServerName: req.Observe.ServerName}
	} else if home, _, ok := plan.Destination(plan.KeyHome); ok && home.VerifyAddress != "" {
		agents["observe"] = agents[home.TargetID]
		plan.Observe = &orderedrollout.Observe{AgentID: home.AgentID, AgentRole: home.AgentRole, Address: home.VerifyAddress, ServerName: home.VerifyName}
	}
	if err := plan.Validate(); err != nil {
		return bad("%s", err.Error())
	}
	statement := orderedRolloutStatement(plan, identity.Name, agents)
	window, err := a.orderedRolloutWindow(ctx, tenantID, identity, plan.Overlap)
	if err != nil {
		return orderedRolloutDraft{}, err
	}
	if window != "" {
		statement = append(statement, window)
	}
	needs := orderedRolloutNeeds(plan)
	notReady, err := a.orderedRolloutNotReady(ctx, tenantID, needs)
	if err != nil {
		return orderedRolloutDraft{}, err
	}
	return orderedRolloutDraft{plan: plan, statement: statement, notReady: notReady, needs: needs}, nil
}

// orderedRolloutWindow refuses an overlap that the certificate in service has no time
// left for, and says whether the renewal of a certificate of its lifetime leaves a run
// its time. The sentence does not depend on the time of day, so that the approval of
// one request still fits when it is sent again.
func (a *API) orderedRolloutWindow(ctx context.Context, tenantID string, identity store.Identity, overlap time.Duration) (string, error) {
	current, found, err := a.certificateInService(ctx, tenantID, identity)
	if err != nil || !found || current.NotAfter == nil {
		return "", err
	}
	if left := time.Until(*current.NotAfter); overlap > 0 && left > 0 && overlap >= left {
		return "", errStatus(http.StatusBadRequest, fmt.Sprintf("the overlap of %s is longer than what is left of the certificate (%d hours): set overlap_hours to %d or less, or renew the certificate first",
			orderedRolloutSpan(overlap), int(left.Hours()), max(int(left.Hours())-1, 0)))
	}
	if current.NotBefore == nil {
		return "", nil
	}
	return orderedrollout.WindowSentence(overlap, current.NotAfter.Sub(*current.NotBefore)), nil
}

func (a *API) certificateInService(ctx context.Context, tenantID string, identity store.Identity) (store.Certificate, bool, error) {
	fingerprint, deployed, err := a.store.LatestDeployedCertificateFingerprintForIdentity(ctx, tenantID, identity.ID)
	if err != nil {
		return store.Certificate{}, false, err
	}
	if deployed {
		certificate, err := a.store.GetCertificateByFingerprint(ctx, tenantID, fingerprint)
		return certificate, err == nil, err
	}
	if identity.OwnerID == "" {
		return store.Certificate{}, false, nil
	}
	issued, err := a.store.ListActiveIssuedCertificatesForIdentity(ctx, tenantID, identity.OwnerID, identity.Name)
	if err != nil || len(issued) == 0 {
		return store.Certificate{}, false, err
	}
	return issued[len(issued)-1], true, nil
}

// orderedRolloutNeed starts a stored line of an approval request that says which
// agent has to run which job. The line is read, not approved.
const orderedRolloutNeed = "rollout_needs: "

// orderedRolloutNeeds lists those lines for a plan.
func orderedRolloutNeeds(plan orderedrollout.Plan) []string {
	var out []string
	need := func(agent, kind string) {
		if line := orderedRolloutNeed + agent + " " + kind; !slices.Contains(out, line) {
			out = append(out, line)
		}
	}
	for _, d := range plan.Destinations() {
		need(d.AgentID, orderedrollout.JobStep)
		if d.Copy {
			need(d.AgentID, orderedrollout.JobOffer)
		}
	}
	if plan.Observe != nil {
		need(plan.Observe.AgentID, orderedrollout.JobObserve)
	}
	return out
}

// orderedRolloutNotReady says, as things are now, which agent needs which
// version or setting before a run can use it.
func (a *API) orderedRolloutNotReady(ctx context.Context, tenantID string, lines []string) ([]string, error) {
	if a.orderedRolloutAgents == nil {
		return nil, nil
	}
	var out []string
	for _, line := range lines {
		rest, found := strings.CutPrefix(line, orderedRolloutNeed)
		agent, kind, two := strings.Cut(rest, " ")
		if !found || !two {
			continue
		}
		gap, err := a.orderedRolloutAgents.OrderedRolloutAgentGap(ctx, tenantID, agent, kind)
		if err != nil {
			return nil, err
		}
		if sentence := "Not ready today: " + gap + "."; gap != "" && !slices.Contains(out, sentence) {
			out = append(out, sentence)
		}
	}
	return out, nil
}

// orderedRolloutStatement is what an approver reads: every destination, every
// copy of the key, what happens to the old certificate and where traffic may end.
func orderedRolloutStatement(plan orderedrollout.Plan, certificate string, agents map[string]string) []string {
	out := []string{fmt.Sprintf("Every renewal of the certificate %s goes through this order, whatever starts it.", certificate)}
	for i, stage := range plan.Stages {
		var names []string
		for _, d := range stage.Destinations {
			names = append(names, fmt.Sprintf("%s (%s%s, worked by agent %s, settings %s)", d.TargetName, d.Connector,
				destinationPlace(d), agents[d.TargetID], destinationDigest(d)))
		}
		what := "the new certificate is put into service, one destination after another"
		switch {
		case stage.Mode == orderedrollout.ModeBeside:
			what = "the new certificate is added beside the old one, before any server changes"
		case stage.Together:
			what = "the new certificate is put into service at all of them together"
		}
		out = append(out, fmt.Sprintf("Stage %d: %s: %s.", i+1, strings.Join(names, ", "), what))
		for _, d := range stage.Destinations {
			if owner := agents["owner:"+d.TargetID]; owner != "" {
				out = append(out, fmt.Sprintf("%s hears when %s holds a run up.", owner, d.TargetName))
			}
		}
	}
	home, _, _ := plan.Destination(plan.KeyHome)
	out = append(out, fmt.Sprintf("The private key is made at %s by agent %s.", home.TargetName, agents[home.TargetID]))
	for _, d := range plan.Copies() {
		out = append(out, fmt.Sprintf("A copy of the private key goes to %s (%s%s), sealed for agent %s. The control plane cannot open it. Settings %s.",
			d.TargetName, d.Connector, destinationPlace(d), agents[d.TargetID], destinationDigest(d)))
	}
	if plan.Observe != nil {
		name := ""
		if plan.Observe.ServerName != "" {
			name = " as " + plan.Observe.ServerName
		}
		out = append(out, fmt.Sprintf("Agent %s connects to %s%s to see that the new certificate is served.", agents["observe"], plan.Observe.Address, name))
	}
	out = append(out, fmt.Sprintf("Both certificates stay side by side for %s; after that the old one is removed. After a key compromise: %s.", orderedRolloutSpan(plan.Overlap), orderedRolloutSpan(plan.CompromiseOverlap)))
	if plan.RevokeOld {
		out = append(out, "The old certificate is revoked at the end of a run.")
	} else {
		out = append(out, "The old certificate is revoked only when its key is compromised.")
	}
	for _, d := range plan.Destinations() {
		if d.WindowAllowed {
			out = append(out, fmt.Sprintf("%s may be changed in a moment in which it and the server hold different certificates: connections can fail then.", d.TargetName))
		}
	}
	return out
}

// destinationPlace says where a destination is: the addresses that a key goes to
// and what is changed there. An approval is of these words.
func destinationPlace(d orderedrollout.Target) string {
	var settings struct {
		Endpoint       string `json:"endpoint"`
		PeerEndpoint   string `json:"peer_endpoint"`
		Manager        string `json:"manager"`
		DeviceGroup    string `json:"device_group"`
		Template       string `json:"template"`
		InspectionRule string `json:"inspection_rule"`
		Vsys           string `json:"vsys"`
	}
	// A setting of another shape is left out here and still counts in the digest.
	_ = json.Unmarshal(d.Config, &settings)
	out := ""
	say := func(label, value string) {
		if value != "" {
			out += ", " + label + " " + value
		}
	}
	at := "management address"
	if settings.Manager == "panorama" {
		at = "Panorama"
	}
	say(at, shownAddress(settings.Endpoint))
	say("second member of the pair", shownAddress(settings.PeerEndpoint))
	say("device group", settings.DeviceGroup)
	say("template", settings.Template)
	say("virtual system", settings.Vsys)
	say("decryption rule", settings.InspectionRule)
	listener := d.VerifyAddress
	if listener != "" && d.VerifyName != "" {
		listener += " as " + d.VerifyName
	}
	say("listener", listener)
	// For a cloud store the address is the provider's, the same for everybody:
	// whose store it is stands in the other settings.
	if device, err := orderedrollout.CopyDevice(d.Connector, d.Config, d.VerifyAddress); err == nil && connector.IsRelayVantageFamily(d.Connector) {
		say("key goes to", device)
	}
	return out
}

// shownAddress is an address without a name or password written into it.
func shownAddress(address string) string {
	if u, err := url.Parse(address); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return address
}

// destinationDigest stands for everything that the order holds about a
// destination, so that a changed one is another statement.
func destinationDigest(d orderedrollout.Target) string {
	// The fields are strings, booleans and settings that were read as JSON.
	raw, err := json.Marshal(d)
	if err != nil {
		raw = []byte(d.TargetRevision)
	}
	return "sha256:" + crypto.SHA256Hex(raw)
}

// orderedRolloutChanges says how an order differs from the revision before it.
func orderedRolloutChanges(before, after orderedrollout.Plan) []string {
	since := fmt.Sprintf("Changed since revision %d: ", before.Revision)
	var out []string
	for _, d := range after.Destinations() {
		was, _, found := before.Destination(d.TargetID)
		switch {
		case !found:
			out = append(out, since+d.TargetName+" is new in the order.")
		case destinationPlace(was) != destinationPlace(d):
			out = append(out, since+d.TargetName+" was at "+strings.TrimPrefix(destinationPlace(was), ", ")+
				" and is now at "+strings.TrimPrefix(destinationPlace(d), ", ")+".")
		case destinationDigest(was) != destinationDigest(d):
			out = append(out, since+"the settings of "+d.TargetName+" are not the ones that were approved.")
		}
	}
	for _, d := range before.Destinations() {
		if _, _, found := after.Destination(d.TargetID); !found {
			out = append(out, since+d.TargetName+" is no longer in the order.")
		}
	}
	return out
}

func orderedRolloutSpan(d time.Duration) string {
	if d >= time.Hour && d%time.Hour == 0 {
		return fmt.Sprintf("%d hours", int(d/time.Hour))
	}
	return fmt.Sprintf("%d minutes", int(d/time.Minute))
}

func (a *API) previewOrderedRollout(w http.ResponseWriter, r *http.Request) {
	var req orderedRolloutRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		draft, err := a.draftOrderedRollout(ctx, tenantID, "preview", req)
		if err != nil {
			return nil, err
		}
		permissions, err := a.orderedRolloutPermissions(ctx, tenantID, draft.plan)
		if err != nil {
			return nil, err
		}
		if !applicationSectionAllowed(ctx, tenantID, authz.AgentsRead) {
			for i := range permissions {
				withholdRolloutPermissionAgent(&permissions[i])
			}
		}
		return orderedRolloutPreviewResponse{Order: withoutDestinationConfig(draft.plan), Statement: draft.statement, NotReady: draft.notReady,
			HostPermissions: permissions}, nil
	})
}

// saveOrderedRollout decides and records one revision of an order.
func (a *API) saveOrderedRollout(ctx context.Context, tenantID, command string, id string, revision int, req orderedRolloutRequest) (orderedRolloutResponse, error) {
	var none orderedRolloutResponse
	draft, err := a.draftOrderedRollout(ctx, tenantID, id, req)
	if err != nil {
		return none, err
	}
	draft.plan.Revision = revision
	if revision > 1 {
		previous, err := a.savedOrderedRollout(ctx, tenantID, id)
		if err != nil {
			return none, err
		}
		var before orderedrollout.Plan
		if err := json.Unmarshal(previous.Plan, &before); err != nil {
			return none, err
		}
		if before.Revision == revision-1 {
			draft.statement = append(draft.statement, orderedRolloutChanges(before, draft.plan)...)
		}
	}
	raw, err := json.Marshal(draft.plan)
	if err != nil {
		return none, err
	}
	principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
	// Each destination of the order gets the certificate and its key, so a rule that protects
	// a name asks for the second person also where the installation does not.
	protected, err := a.orch.ProtectedSites(ctx, tenantID, principal.Subject, draft.plan.IdentityID)
	if err != nil {
		return none, err
	}
	if err := a.decideGovernanceChange(ctx, tenantID, principal.Subject, command, governedChange{
		Change: "ordered_rollout.save", ResourceKind: "ordered_rollout", Action: "approve", ResourceID: draft.plan.IdentityID, ByRule: len(protected) > 0,
		// The request names this rollout and this command: an approval that was spent for one
		// does not answer for the next one.
		Name: draft.plan.Name, From: fmt.Sprintf("rollout:%s revision:%d %s", id, revision-1, command), Reason: req.Reason, Statement: draft.statement,
		Beside: draft.needs, Warnings: draft.notReady,
	}); err != nil {
		return none, err
	}
	if err := a.orch.SaveOrderedRollout(ctx, tenantID, projections.OrderedRolloutSaved{ID: id, IdentityID: draft.plan.IdentityID,
		Name: draft.plan.Name, Revision: revision, Plan: raw, By: principal.Subject}); err != nil {
		return none, orderedRolloutConflict(err)
	}
	saved, err := a.savedOrderedRollout(ctx, tenantID, id)
	if err != nil {
		return none, err
	}
	out, err := a.orderedRolloutView(ctx, tenantID, saved)
	out.Statement, out.NotReady = draft.statement, draft.notReady
	return out, err
}

// orderedRolloutConflict answers what a person can put right, or wait for, as a conflict.
func orderedRolloutConflict(err error) error {
	switch {
	case errors.Is(err, store.ErrIdentityIssuanceBusy):
		return errStatus(http.StatusConflict, "this certificate is being worked on right now: try again in a moment")
	case errors.Is(err, orderedrollout.ErrNotNow), errors.Is(err, orchestrator.ErrOrderedRolloutChanged), errors.Is(err, orchestrator.ErrOrderedRolloutRunning):
		return errStatusFrom(http.StatusConflict, err)
	}
	return err
}

//trstctl:mutation
func (a *API) createOrderedRollout(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req orderedRolloutRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "ordered rollouts are not configured")
		}
		id := googleuuid.NewSHA1(googleuuid.NameSpaceOID, []byte("ordered-rollout\x00"+tenantID+"\x00"+idempotencyKey)).String()
		if existing, found, err := a.store.OrderedRolloutForIdentity(ctx, tenantID, req.IdentityID); err != nil && !store.IsNotFound(err) {
			return 0, nil, err
		} else if found && existing.ID != id {
			return 0, nil, errStatus(http.StatusConflict, "this certificate has an ordered rollout already: change it, or end it first")
		}
		out, err := a.saveOrderedRollout(ctx, tenantID, idempotencyKey, id, 1, req)
		return http.StatusCreated, out, err
	})
}

//trstctl:mutation
func (a *API) updateOrderedRollout(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req orderedRolloutRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		saved, err := a.savedOrderedRollout(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if saved.Status != store.OrderedRolloutActive || saved.IdentityID != req.IdentityID {
			return 0, nil, errStatus(http.StatusConflict, "an ended rollout cannot change, and a rollout keeps its certificate")
		}
		if req.Revision != saved.Revision {
			return 0, nil, errStatus(http.StatusConflict, fmt.Sprintf("send revision %d, the one you changed; read the rollout again if yours is older", saved.Revision))
		}
		out, err := a.saveOrderedRollout(ctx, tenantID, idempotencyKey, saved.ID, saved.Revision+1, req)
		return http.StatusOK, out, err
	})
}

//trstctl:mutation
func (a *API) endOrderedRollout(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req orderedRolloutReason
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		saved, err := a.savedOrderedRollout(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		if saved.Status == store.OrderedRolloutActive {
			if err := a.decideGovernanceChange(ctx, tenantID, principal.Subject, idempotencyKey, governedChange{
				Change: "ordered_rollout.end", ResourceKind: "ordered_rollout", Action: "approve", ResourceID: saved.IdentityID,
				Name: saved.Name, From: fmt.Sprintf("end:%s revision:%d %s", saved.ID, saved.Revision, idempotencyKey), Reason: req.Reason,
				Statement: []string{fmt.Sprintf("End the ordered rollout %s. Later renewals change one destination only, and nothing keeps the others in step.", saved.Name)},
			}); err != nil {
				return 0, nil, err
			}
			if err := a.orch.EndOrderedRollout(ctx, tenantID, saved.IdentityID, projections.OrderedRolloutEnded{ID: saved.ID, By: principal.Subject, Reason: strings.TrimSpace(req.Reason)}); err != nil {
				return 0, nil, orderedRolloutConflict(err)
			}
			if saved, err = a.savedOrderedRollout(ctx, tenantID, saved.ID); err != nil {
				return 0, nil, err
			}
		}
		out, err := a.orderedRolloutView(ctx, tenantID, saved)
		return http.StatusOK, out, err
	})
}

//trstctl:mutation
func (a *API) startOrderedRolloutRun(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req orderedRolloutStartRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		saved, err := a.savedOrderedRollout(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if saved.Status != store.OrderedRolloutActive {
			return 0, nil, errStatus(http.StatusConflict, "this rollout has ended")
		}
		principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = "run of the ordered rollout started by a person"
		}
		// The same act as "Renew now": every check of a renewal applies.
		status, body, err := a.executeIdentityTransition(ctx, tenantID, principal, saved.IdentityID,
			transitionRequest{To: string(orchestrator.StateRenewing), Reason: reason}, idempotencyKey)
		if err == nil && status == http.StatusOK {
			status = http.StatusAccepted
		}
		return status, body, err
	})
}

func (a *API) orderedRolloutRunView(ctx context.Context, tenantID, runID string) (orderedRolloutRunResponse, error) {
	var out orderedRolloutRunResponse
	if a.orch == nil {
		return out, errStatus(http.StatusServiceUnavailable, "ordered rollouts are not configured")
	}
	plan, run, _, err := a.orch.LoadOrderedRolloutRun(ctx, tenantID, runID)
	if store.IsNotFound(err) {
		return out, errStatus(http.StatusNotFound, "run not found")
	}
	if err != nil {
		return out, err
	}
	out = orderedRolloutRunResponse{ID: run.ID, RolloutID: run.RolloutID, IdentityID: run.IdentityID, Revision: run.Revision,
		Sequence: run.Sequence, Trigger: run.Trigger, Compromise: run.Compromise, Step: string(run.Step), Status: string(run.Status),
		Why: run.Why, Next: run.Next, OverlapUntil: run.OverlapUntil, StartedAt: run.StartedAt, ChangedAt: run.ChangedAt,
		EndedAt: run.EndedAt, LeftOut: run.LeftOut, Probe: run.Probe, Destinations: []orderedRolloutRunDestination{}}
	out.Traffic, _ = orderedrollout.Traffic(plan, run, time.Now().UTC())
	if run.Old != nil {
		out.OldFingerprint = run.Old.Fingerprint
	}
	if run.New != nil {
		out.NewFingerprint = run.New.Fingerprint
	}
	for _, stage := range plan.Stages {
		for _, d := range stage.Destinations {
			item := orderedRolloutRunDestination{TargetID: d.TargetID, Name: d.TargetName, Mode: string(stage.Mode)}
			// The latest phase that was asked for says where this destination is.
			for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseCheck, orderedrollout.PhaseAdd, orderedrollout.PhaseSwitch,
				orderedrollout.PhaseObserve, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
				if job := run.Jobs[orderedrollout.JobKey(d.TargetID, phase)]; job != nil {
					item.Phase, item.State, item.Why = string(phase), string(job.State), job.Why
				}
			}
			out.Destinations = append(out.Destinations, item)
		}
	}
	if a.orderedRolloutAgents != nil {
		if out.Waiting, err = a.orderedRolloutAgents.OrderedRolloutWaiting(ctx, tenantID, plan, run); err != nil {
			return out, err
		}
		if !applicationSectionAllowed(ctx, tenantID, authz.AgentsRead) {
			for i := range out.Waiting {
				withholdRolloutAgent(&out.Waiting[i])
			}
		}
	}
	if out.Units, err = a.store.ListOrderedRolloutUnits(ctx, tenantID, runID); err != nil {
		return out, err
	}
	out.KeyCopies, err = a.store.ListOrderedRolloutKeyCopies(ctx, tenantID, runID)
	if out.Units == nil {
		out.Units = []store.OrderedRolloutUnit{}
	}
	if out.KeyCopies == nil {
		out.KeyCopies = []store.OrderedRolloutKeyCopy{}
	}
	return out, err
}

func (a *API) listOrderedRolloutRuns(w http.ResponseWriter, r *http.Request) {
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		saved, err := a.savedOrderedRollout(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		rows, err := a.store.ListOrderedRolloutRuns(ctx, tenantID, saved.ID, false, 50)
		if err != nil {
			return nil, err
		}
		items := make([]orderedRolloutRunResponse, 0, len(rows))
		for _, row := range rows {
			item, err := a.orderedRolloutRunView(ctx, tenantID, row.ID)
			if err != nil {
				return nil, err
			}
			items = append(items, item)
		}
		return listResponse{Items: items}, nil
	})
}

func (a *API) getOrderedRolloutRun(w http.ResponseWriter, r *http.Request) {
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		return a.orderedRolloutRunView(ctx, tenantID, r.PathValue("id"))
	})
}

func (a *API) getOrderedRolloutRunRecord(w http.ResponseWriter, r *http.Request) {
	a.orderedRolloutRead(w, r, func(ctx context.Context, tenantID string) (any, error) {
		run, err := a.orderedRolloutRunView(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return nil, err
		}
		if a.audit == nil {
			return nil, errStatus(http.StatusServiceUnavailable, "record signing is not configured")
		}
		payload, err := json.Marshal(struct {
			Kind     string                    `json:"kind"`
			TenantID string                    `json:"tenant_id"`
			Run      orderedRolloutRunResponse `json:"run"`
		}{"ordered_rollout_record", tenantID, run})
		if err != nil {
			return nil, err
		}
		signature, err := a.audit.SignArtifact(jose.ArtifactOrderedRolloutRecord, payload)
		if err != nil {
			return nil, errStatus(http.StatusServiceUnavailable, "the record could not be signed; check the audit signing key")
		}
		return orderedRolloutRecordResponse{Record: payload, Signature: signature}, nil
	})
}

// actOnOrderedRolloutRun is a person's act on a run.
//
//trstctl:mutation
func (a *API) actOnOrderedRolloutRun(kind orderedrollout.InputKind) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		idempotencyKey := r.Header.Get("Idempotency-Key")
		a.mutateDurable(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
			var req orderedRolloutActRequest
			if err := decodeJSON(r, &req); err != nil {
				return 0, nil, errWithStatus(http.StatusBadRequest, err)
			}
			id := r.PathValue("id")
			current, err := a.orderedRolloutRunView(ctx, tenantID, id)
			if err != nil {
				return 0, nil, err
			}
			if req.Sequence != 0 && req.Sequence != current.Sequence {
				// Before anybody is asked to approve something that cannot happen.
				return 0, nil, errStatus(http.StatusConflict, "the run changed since you read it; read it again")
			}
			principal, _ := ctx.Value(principalCtxKey).(authz.Principal)
			reason := strings.TrimSpace(req.Reason)
			if len(reason) > 500 {
				return 0, nil, errStatus(http.StatusBadRequest, "reason is at most 500 characters")
			}
			if kind == orderedrollout.InputLeaveOut {
				_, run, _, err := a.orch.LoadOrderedRolloutRun(ctx, tenantID, id)
				if err != nil {
					return 0, nil, err
				}
				if err := a.decideGovernanceChange(ctx, tenantID, principal.Subject, idempotencyKey, governedChange{
					Change: "ordered_rollout.leave_out", ResourceKind: "ordered_rollout", Action: "approve", ResourceID: current.IdentityID,
					Name: req.UnitID, From: "run:" + id + ":" + req.DestinationID + ":" + req.UnitID, Reason: reason,
					Statement: []string{fmt.Sprintf("Leave unit %s out of this run. %s", req.UnitID, run.LeaveOutWords(req.DestinationID))},
				}); err != nil {
					return 0, nil, err
				}
			}
			_, err = a.orch.ApplyOrderedRollout(ctx, tenantID, id, principal.Subject, orderedrollout.Input{Kind: kind,
				DestinationID: req.DestinationID, UnitID: req.UnitID, Reason: reason, Sequence: req.Sequence})
			if err != nil {
				return 0, nil, orderedRolloutConflict(err)
			}
			out, err := a.orderedRolloutRunView(ctx, tenantID, id)
			return http.StatusOK, out, err
		})
	}
}

func orderedRolloutSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	boolean := func() *Schema { return &Schema{Type: "boolean"} }
	when := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	list := func(item *Schema) *Schema { return &Schema{Type: "array", Items: item} }
	object := func(properties map[string]*Schema, required ...string) *Schema {
		return &Schema{Type: "object", Properties: properties, Required: required}
	}
	open := func() *Schema { return &Schema{Type: "object"} }
	mode := &Schema{Type: "string", Enum: []string{string(orderedrollout.ModeBeside), string(orderedrollout.ModeServe)}}
	destination := object(map[string]*Schema{"target_id": str(), "copy_key": boolean(), "window_allowed": boolean(), "owner_id": str()}, "target_id")
	stage := object(map[string]*Schema{"mode": mode, "together": boolean(), "destinations": list(destination)}, "mode", "destinations")
	observe := object(map[string]*Schema{"agent_id": str(), "address": str(), "server_name": str()}, "agent_id", "address")
	rollout := object(map[string]*Schema{"id": str(), "name": str(), "identity_id": str(), "revision": integer(), "status": str(),
		"held_why": str(), "order": open(), "statement": list(str()), "not_ready": list(str()), "open_run_id": str(), "created_at": when(), "updated_at": when()},
		"id", "name", "identity_id", "revision", "status", "order")
	waiting := object(map[string]*Schema{"destination_id": str(), "name": str(), "phase": str(), "agent": str(), "since": when(),
		"agent_last_seen_at": when(), "why": str(), "look_at": str()}, "destination_id", "since", "why", "look_at")
	runDestination := object(map[string]*Schema{"target_id": str(), "name": str(), "mode": str(), "phase": str(), "state": str(), "why": str()}, "target_id", "name", "mode")
	unit := object(map[string]*Schema{"run_id": str(), "destination_id": str(), "unit_id": str(), "name": str(), "kind": str(), "version": str(),
		"phase": str(), "state": str(), "active": list(str()), "why": str(), "next": str(), "seen_at": when()}, "destination_id", "unit_id", "state")
	leftOut := object(map[string]*Schema{"destination_id": str(), "unit_id": str(), "name": str(), "reason": str(), "at": when(), "after_take_back": boolean(), "undoing": boolean()}, "destination_id", "unit_id")
	probe := object(map[string]*Schema{"from": str(), "to": str(), "server_name": str(), "fingerprint": str(), "at": when()})
	keyCopy := object(map[string]*Schema{"run_id": str(), "destination_id": str(), "rollout_id": str(), "agent_id": str(), "fingerprint": str(),
		"offer_sha256": str(), "sealed_sha256": str(), "made_at": when()}, "destination_id", "agent_id")
	run := object(map[string]*Schema{"id": str(), "rollout_id": str(), "identity_id": str(), "revision": integer(), "sequence": integer(),
		"trigger": str(), "compromise": boolean(), "step": str(), "status": str(), "why": str(), "next": str(), "traffic": str(), "old_fingerprint": str(),
		"new_fingerprint": str(), "overlap_until": when(), "started_at": when(), "changed_at": when(), "ended_at": when(),
		"destinations": list(runDestination), "units": list(unit), "left_out": list(leftOut), "probe": probe, "key_copies": list(keyCopy), "waiting": list(waiting)},
		"id", "rollout_id", "identity_id", "step", "status", "sequence", "destinations", "units", "key_copies")
	return map[string]*Schema{
		"OrderedRolloutRequest": object(map[string]*Schema{"name": str(), "identity_id": str(), "stages": list(stage), "key_home": str(),
			"overlap_hours": integer(), "compromise_overlap_minutes": integer(), "revoke_old": boolean(), "observe": observe,
			"revision": integer(), "reason": str()}, "name", "identity_id", "stages"),
		"OrderedRollout":     rollout,
		"OrderedRolloutList": object(map[string]*Schema{"items": list(rollout), "next_cursor": str()}, "items"),
		"OrderedRolloutPreview": object(map[string]*Schema{"order": open(), "statement": list(str()), "not_ready": list(str()),
			"host_permissions": list(object(map[string]*Schema{"destination_id": str(), "agent": str(), "device": str(), "entry": str(), "why": str()},
				"destination_id", "agent"))}, "order", "statement"),
		"OrderedRolloutEndRequest":   object(map[string]*Schema{"reason": str()}),
		"OrderedRolloutStartRequest": object(map[string]*Schema{"reason": str()}),
		"OrderedRolloutActRequest":   object(map[string]*Schema{"sequence": integer(), "destination_id": str(), "unit_id": str(), "reason": str()}),
		"OrderedRolloutRun":          run,
		"OrderedRolloutRunList":      object(map[string]*Schema{"items": list(run), "next_cursor": str()}, "items"),
		"OrderedRolloutRecord":       object(map[string]*Schema{"record": open(), "signature": str()}, "record", "signature"),
	}
}
