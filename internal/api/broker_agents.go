// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/approvalresource"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/oneline"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/policy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/subjectmatch"
)

// Who an agent ID belongs to, as a person manages it: register it before its
// first use, change or release its binding, and withdraw an agent with every
// identity it holds. Changing who may have an identity is a change of authority:
// it needs access:write, which a token that only issues does not have, and a
// second person where the deployment requires one.

const (
	brokerAgentApprovalCode    = "broker_agent_approval_required"
	brokerAgentReviewMax       = 120
	brokerAgentMostValues      = 32
	brokerAgentMostTTLSeconds  = 24 * 60 * 60
	brokerAgentRequestedDepth  = 5
	brokerAgentCertificatePage = 100
)

var (
	brokerAgentMethodForm = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	brokerAgentIDForm     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
)

type brokerAgentView struct {
	AgentID        string     `json:"agent_id"`
	State          string     `json:"state"`
	Registered     bool       `json:"registered"`
	Method         string     `json:"method"`
	Subject        string     `json:"subject"`
	SubjectPattern bool       `json:"subject_pattern"`
	Issuer         string     `json:"issuer"`
	TrustSource    string     `json:"trust_source"`
	Scopes         []string   `json:"scopes"`
	MaxTTLSeconds  int64      `json:"max_ttl_seconds"`
	Requesters     []string   `json:"requesters"`
	Principals     []string   `json:"principals"`
	BoundSource    string     `json:"bound_source"`
	UpdatedBy      string     `json:"updated_by"`
	Reason         string     `json:"reason"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

type brokerAgentRegistrationRequest struct {
	Method        string   `json:"method"`
	Subject       string   `json:"subject"`
	Issuer        string   `json:"issuer,omitempty"`
	TrustSource   string   `json:"trust_source,omitempty"`
	Scopes        []string `json:"scopes"`
	MaxTTLSeconds int64    `json:"max_ttl_seconds,omitempty"`
	Requesters    []string `json:"requesters,omitempty"`
	Principals    []string `json:"principals,omitempty"`
}

type brokerAgentEndRequest struct {
	Reason       string   `json:"reason"`
	AlsoAgentIDs []string `json:"also_agent_ids,omitempty"`
}

type brokerAgentResult struct {
	Agent               brokerAgentView `json:"agent"`
	RevokedCertificates int             `json:"revoked_certificates"`
	// Runs and Sessions are the access that had been handed out under the ID and that the
	// command ended, because the workload that held it holds it no longer.
	Runs     []string                  `json:"runs"`
	Sessions []brokerAgentSessionEnded `json:"sessions"`
}

type brokerAgentWithdrawal struct {
	Agents              []brokerAgentView `json:"agents"`
	RevokedCertificates int               `json:"revoked_certificates"`
}

type brokerAgentWithdrawalPreview struct {
	Agent              brokerAgentView `json:"agent"`
	LiveCertificates   int             `json:"live_certificates"`
	RequestedAgentIDs  []string        `json:"requested_agent_ids"`
	SearchedRequesters []string        `json:"searched_requesters"`
	Guidance           string          `json:"guidance"`
}

type brokerAgentList struct {
	Items      []brokerAgentView `json:"items"`
	NextCursor string            `json:"next_cursor"`
}

func (a *API) brokerAgentRoutes() []route {
	agent := []param{pathString("agent_id", "The agent ID.")}
	return []route{
		{method: "GET", path: "/api/v1/broker/agents", opID: "listBrokerAgents",
			summary: "List which workload each agent ID belongs to, including IDs that wait for a person",
			handler: a.listBrokerAgents, query: []param{{name: "cursor", typ: "string", desc: "The next_cursor of the page before."}}, resSchema: "BrokerAgentList", successCode: "200", perm: authz.CertsRead},
		{method: "PUT", path: "/api/v1/broker/agents/{agent_id}", opID: "registerBrokerAgent",
			summary: "Register an agent ID for one workload with its limits, or change its registration",
			handler: a.registerBrokerAgent, pathParams: agent, reqSchema: "BrokerAgentRegistrationRequest",
			resSchema: "BrokerAgentResult", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "POST", path: "/api/v1/broker/agents/{agent_id}/release", opID: "releaseBrokerAgent",
			summary: "Release an agent ID: withdraw its certificates and keys and let another workload take it",
			handler: a.releaseBrokerAgent, pathParams: agent, reqSchema: "BrokerAgentReleaseRequest",
			resSchema: "BrokerAgentResult", successCode: "200", mutation: true, perm: authz.AccessWrite},
		{method: "GET", path: "/api/v1/broker/agents/{agent_id}/withdrawal", opID: "previewBrokerAgentWithdrawal",
			summary: "Review what withdrawing an agent ends, and which agents asked for identities as it",
			handler: a.previewBrokerAgentWithdrawal, pathParams: agent, query: []param{{name: "requester", typ: "string", desc: "A sign-in that the agent uses, to find the agents it asked identities for."}},
			resSchema: "BrokerAgentWithdrawalPreview", successCode: "200", perm: authz.CertsRead},
		{method: "POST", path: "/api/v1/broker/agents/{agent_id}/withdraw", opID: "withdrawBrokerAgent",
			summary: "Withdraw an agent at once: every certificate and key it holds, and no new identity until a person decides",
			handler: a.withdrawBrokerAgent, pathParams: agent, reqSchema: "BrokerAgentWithdrawRequest",
			resSchema: "BrokerAgentWithdrawal", successCode: "200", mutation: true, perm: authz.AccessWrite},
	}
}

func viewBrokerAgent(agent store.BrokerAgent) brokerAgentView {
	view := brokerAgentView{AgentID: agent.AgentID, State: agent.State, Registered: agent.Registered, Method: agent.Method,
		Subject: agent.Subject, SubjectPattern: agent.SubjectPattern, Issuer: agent.Issuer, TrustSource: agent.TrustSource,
		Scopes: append([]string{}, agent.Scopes...), MaxTTLSeconds: agent.MaxTTLSeconds,
		Requesters: append([]string{}, agent.Requesters...), Principals: append([]string{}, agent.Principals...),
		BoundSource: agent.BoundSource, UpdatedBy: agent.UpdatedBy, Reason: agent.Reason}
	if !agent.UpdatedAt.IsZero() {
		at := agent.UpdatedAt.UTC()
		view.UpdatedAt = &at
	}
	return view
}

// brokerAgentOwner is the owner record the broker keeps for an agent ID.
func (a *API) brokerAgentOwner(tenantID, agentID string) string {
	return orchestrator.BrokerAgentOwnerID(tenantID, agentID)
}

// currentBrokerAgent reads the binding of an ID, or what its certificates show
// where none is recorded. known is false for an ID that nothing uses.
func (a *API) currentBrokerAgent(ctx context.Context, tenantID, agentID string) (agent store.BrokerAgent, recorded, known bool, err error) {
	agent, recorded, err = a.store.GetBrokerAgent(ctx, tenantID, agentID)
	if err != nil || recorded {
		return agent, recorded, recorded, err
	}
	history, err := a.store.ReadBrokerAgentHistory(ctx, tenantID, agentID, a.brokerAgentOwner(tenantID, agentID))
	if err != nil || !history.Found() {
		return store.BrokerAgent{AgentID: agentID}, false, false, err
	}
	if history.Undecided {
		return store.BrokerAgent{AgentID: agentID, State: "waiting"}, false, true, nil
	}
	return store.BrokerAgent{AgentID: history.AgentID, State: store.BrokerAgentActive, Method: history.Method,
		Subject: history.Subject, BoundSource: store.BrokerAgentFromHistory}, false, true, nil
}

func (a *API) listBrokerAgents(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, ErrBrokerUnavailable)
		return
	}
	const page = 100
	agents, unbound, err := a.store.ListBrokerAgents(r.Context(), tenantID, r.URL.Query().Get("cursor"), page+1)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := brokerAgentList{Items: []brokerAgentView{}}
	if len(agents) > page {
		agents = agents[:page]
		out.NextCursor = store.BrokerAgentFold(agents[page-1].AgentID)
	}
	for _, agent := range agents {
		out.Items = append(out.Items, viewBrokerAgent(agent))
	}
	seen := map[string]bool{}
	for _, id := range unbound {
		if seen[store.BrokerAgentFold(id)] {
			continue
		}
		seen[store.BrokerAgentFold(id)] = true
		agent, _, known, err := a.currentBrokerAgent(r.Context(), tenantID, id)
		if err != nil {
			a.writeError(w, err)
			return
		}
		if known {
			out.Items = append(out.Items, viewBrokerAgent(agent))
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}

// brokerAgentValues trims a list a person wrote and refuses blank, repeated or
// oversized entries.
func brokerAgentValues(values []string, field string) ([]string, error) {
	out := []string{}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || len(value) > 256 {
			return nil, errStatus(http.StatusBadRequest, field+" must not hold a blank or oversized entry")
		}
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	if len(out) > brokerAgentMostValues {
		return nil, errStatus(http.StatusBadRequest, fmt.Sprintf("%s holds at most %d entries", field, brokerAgentMostValues))
	}
	sort.Strings(out)
	return out, nil
}

func brokerAgentRegistrationFrom(agentID string, req brokerAgentRegistrationRequest) (projections.BrokerAgentRegistration, error) {
	out := projections.BrokerAgentRegistration{AgentID: agentID, Method: strings.TrimSpace(req.Method),
		Subject: strings.TrimSpace(req.Subject), Issuer: strings.TrimSpace(req.Issuer),
		TrustSource: strings.TrimSpace(req.TrustSource), MaxTTLSeconds: req.MaxTTLSeconds}
	if !brokerAgentMethodForm.MatchString(out.Method) {
		return out, errStatus(http.StatusBadRequest, "method is required: the attestation method that the workload proves itself with, such as k8s_sat")
	}
	if out.Subject == "" || len(out.Subject) > 512 || strings.ContainsFunc(out.Subject, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return out, errStatus(http.StatusBadRequest, "subject is required: the attested subject of the workload, or a pattern with *")
	}
	out.SubjectPattern = strings.Contains(out.Subject, "*")
	if !subjectmatch.Bounds(out.Subject) {
		return out, errStatus(http.StatusBadRequest, "a subject of only * would give the ID to every workload: name part of the subject")
	}
	var err error
	if out.Scopes, err = brokerAgentValues(req.Scopes, "scopes"); err != nil {
		return out, err
	}
	if len(out.Scopes) == 0 {
		return out, errStatus(http.StatusBadRequest, "name at least one scope that the agent may ask for")
	}
	if out.MaxTTLSeconds < 0 || out.MaxTTLSeconds > brokerAgentMostTTLSeconds {
		return out, errStatus(http.StatusBadRequest, "max_ttl_seconds must be between 0 (the broker's limit) and 86400")
	}
	if out.Requesters, err = brokerAgentValues(req.Requesters, "requesters"); err != nil {
		return out, err
	}
	out.Principals, err = brokerAgentValues(req.Principals, "principals")
	return out, err
}

func sameBrokerRegistration(agent store.BrokerAgent, want projections.BrokerAgentRegistration) bool {
	return agent.State == store.BrokerAgentActive && agent.Registered && agent.AgentID == want.AgentID &&
		agent.Method == want.Method && agent.Subject == want.Subject && agent.Issuer == want.Issuer && agent.TrustSource == want.TrustSource &&
		agent.MaxTTLSeconds == want.MaxTTLSeconds && slices.Equal(agent.Scopes, want.Scopes) &&
		slices.Equal(agent.Requesters, want.Requesters) && slices.Equal(agent.Principals, want.Principals)
}

// brokerAgentTrustSource is the trust source that a registration binds the ID to: the one
// the person names, else the one the ID is bound to already, else the only one that could
// verify the workload. Two sources with one issuer are two platforms that nothing but a
// person can tell apart. Sources with their own issuers are told apart by the first proof.
func (a *API) brokerAgentTrustSource(ctx context.Context, tenantID string, current store.BrokerAgent,
	want projections.BrokerAgentRegistration,
) (string, error) {
	if want.TrustSource == "" && current.State == store.BrokerAgentActive && current.Method == want.Method &&
		current.Subject == want.Subject && current.Issuer == want.Issuer && current.TrustSource != "" {
		return current.TrustSource, nil
	}
	sources, err := a.store.ListWorkloadAttesterTrustSources(ctx, tenantID)
	if err != nil {
		return "", err
	}
	var fits, names []string
	issuers, alike := map[string]bool{}, false
	for _, source := range sources {
		if source.Method != want.Method || !source.Enabled || source.RevokedAt != nil ||
			want.Issuer != "" && source.Issuer != "" && source.Issuer != want.Issuer {
			continue
		}
		if source.ID == want.TrustSource {
			return source.ID, nil
		}
		alike = alike || issuers[source.Issuer]
		issuers[source.Issuer] = true
		fits, names = append(fits, source.ID), append(names, fmt.Sprintf("%s (%s)", oneline.Text(source.Name, brokerAgentReviewMax), source.ID))
	}
	switch {
	case want.TrustSource != "":
		return "", errStatus(http.StatusUnprocessableEntity, "trust_source is not an enabled trust source for this method and issuer. List the trust sources and use the ID of one of them")
	case len(fits) == 1:
		return fits[0], nil
	case alike:
		return "", errStatus(http.StatusUnprocessableEntity, "more than one trust source could verify this workload: "+strings.Join(names, ", ")+". Set trust_source to the ID of the one whose workload you mean")
	}
	return "", nil
}

// askedRegistration says each fact of a registration, and of a change also what the ID has
// now, so that the second person sees what they give and what they replace.
func (a *API) askedRegistration(ctx context.Context, tenantID string, want projections.BrokerAgentRegistration,
	current store.BrokerAgent, known bool,
) (approvalresource.Asked, error) {
	sources, err := a.store.ListWorkloadAttesterTrustSources(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	source := func(id string) string {
		if id == "" {
			return "the one that verifies the workload's next proof"
		}
		for _, s := range sources {
			if s.ID == id {
				return s.Name + " (" + id + ")"
			}
		}
		return id
	}
	issuer := func(v string) string {
		if v == "" {
			return "the trust source's own"
		}
		return v
	}
	lifetime := func(seconds int64) string {
		if seconds == 0 {
			return "the broker's limit"
		}
		return fmt.Sprintf("%d seconds", seconds)
	}
	var asked approvalresource.Asked
	asked.Add("agent ID", want.AgentID)
	asked.Add("method", want.Method)
	asked.Add("workload", want.Subject)
	asked.Add("issuer", issuer(want.Issuer))
	asked.Add("trust source", source(want.TrustSource))
	asked.Each("scope", want.Scopes, "none")
	asked.Add("longest lifetime", lifetime(want.MaxTTLSeconds))
	asked.Each("who may ask", want.Requesters, "anybody who may issue certificates")
	asked.Each("sign-in of the agent", want.Principals, "none named")
	if !known {
		return asked, nil
	}
	asked.Add("now state", current.State)
	asked.Add("now method", current.Method)
	asked.Add("now workload", current.Subject)
	asked.Add("now issuer", issuer(current.Issuer))
	asked.Add("now trust source", source(current.TrustSource))
	if current.Registered {
		asked.Each("now scope", current.Scopes, "none")
		asked.Add("now longest lifetime", lifetime(current.MaxTTLSeconds))
		asked.Each("now who may ask", current.Requesters, "anybody who may issue certificates")
		asked.Each("now sign-in of the agent", current.Principals, "none named")
	} else {
		asked.Add("now limits", "not registered, so no limits")
	}
	return asked, nil
}

func askedRelease(current store.BrokerAgent, reason string) approvalresource.Asked {
	var asked approvalresource.Asked
	asked.Add("agent ID", current.AgentID)
	asked.Add("method", current.Method)
	asked.Add("workload", current.Subject)
	asked.Add("issuer", current.Issuer)
	asked.Add("revocation reason", reason)
	return asked
}

// brokerAgentApproval asks for, or spends, the second person's approval of
// exactly this command where the deployment requires one.
func (a *API) brokerAgentApproval(ctx context.Context, tenantID, commandKey string, principal authz.Principal,
	action string, command any, review string, asked approvalresource.Asked, reason string, from store.BrokerAgent, toState string,
) (*store.OperationApprovalUse, error) {
	if !a.gate.RequireApproval {
		return nil, nil
	}
	resourceID, evidence, err := projections.BrokerAgentApprovalBinding(action, command)
	if err != nil {
		return nil, err
	}
	fromState := from.State
	if fromState == "" {
		fromState = "unbound"
	}
	authority, err := a.gate.requireApproval(ctx, principal, tenantID, resourceID, policy.Action(action), &ApprovalIntent{
		ResourceKind: projections.BrokerAgentApprovalKind, ResourceName: review, FromState: fromState, ToState: toState,
		TargetVersion: uint64(max(from.Revision, 0)) + 1, Reason: reason,
		EvidenceRefs: []string{evidence, "idempotency-key-sha256:" + crypto.SHA256Hex([]byte(commandKey))},
		Facts:        asked,
	})
	var denial *gateError
	if errors.As(err, &denial) {
		detail := denial.detail
		if denial.approval != nil && !denial.approval.Disposition.Terminal() {
			detail = "This change of who may have an identity needs a second person. " + detail
		}
		refusal := errStatus(denial.status, detail)
		refusal.ext = approvalRefusalExtension(brokerAgentApprovalCode, denial.approval, nil)
		return nil, refusal
	}
	if err != nil {
		return nil, err
	}
	use := approvalUse(*authority)
	return &use, nil
}

// revokeBrokerAgentCertificates revokes the agent's certificates that could
// still be used and that keep does not claim, through the certificate
// revocation that the revocation center runs.
func (a *API) revokeBrokerAgentCertificates(ctx context.Context, tenantID, commandKey string, principal authz.Principal,
	agentID, reason string, keep func(*store.BrokerIssuance) bool,
) (int, error) {
	revoked, after := 0, ""
	for {
		page, err := a.store.ListLiveBrokerAgentCertificates(ctx, tenantID, agentID, a.brokerAgentOwner(tenantID, agentID),
			after, time.Now().UTC(), brokerAgentCertificatePage)
		if err != nil || len(page) == 0 {
			return revoked, err
		}
		after = page[len(page)-1].ID
		var ids []string
		for _, certificate := range page {
			if keep == nil || !keep(certificate.Issuance) {
				ids = append(ids, certificate.ID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		if a.certRevocationAuthority == nil {
			return revoked, errStatus(http.StatusServiceUnavailable, "certificate revocation authority is not configured")
		}
		set := crypto.SHA256Hex([]byte(strings.Join(ids, "\n")))
		key := commandKey + ":" + set[:16]
		result, err := a.orch.BulkRevokeCertificates(ctx, tenantID, key, crypto.SHA256Hex([]byte(principal.Subject+"\n"+key+"\n"+reason+"\n"+set)),
			ids, reason, orchestrator.CertificateRevocationChecks{
				Authority: a.certRevocationAuthority,
				// The decision about the agent is the approval; every other check runs.
				Authorize: a.certificateRevocationAuthorize(tenantID, principal, true),
			})
		if err != nil {
			return revoked, err
		}
		revoked += result.TotalRevoked
		if result.TotalFailed > 0 {
			return revoked, errStatus(http.StatusServiceUnavailable, fmt.Sprintf("%d certificates of agent %q were not revoked; repeat the command with the same Idempotency-Key", result.TotalFailed, agentID))
		}
	}
}

// mayEndIdentities refuses, before anything is recorded, a person who may decide
// about agents but may not revoke the certificates the decision ends.
func mayEndIdentities(principal authz.Principal, tenantID string) error {
	if principal.Can(authz.CertsRevoke, authz.Scope{TenantID: tenantID}) {
		return nil
	}
	return errStatus(http.StatusForbidden, "this decision revokes certificates of the agent, so it needs certs:revoke as well as access:write")
}

// brokerAgentCommand is the common start of a management command: who asks, and about
// which agent. The handler passes the result to mutate with the caller's key.
func (a *API) brokerAgentCommand(r *http.Request, key string,
	fn func(ctx context.Context, tenantID, key string, principal authz.Principal, agentID string) (any, error),
) func(ctx context.Context, tenantID string) (int, any, error) {
	agentID := strings.TrimSpace(r.PathValue("agent_id"))
	return func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil || a.orch == nil {
			return 0, nil, ErrBrokerUnavailable
		}
		principal, err := requestAuthzPrincipal(ctx)
		if err != nil {
			return 0, nil, err
		}
		if agentID == "" || len(agentID) > 256 {
			return 0, nil, errStatus(http.StatusNotFound, "agent not found")
		}
		out, err := fn(ctx, tenantID, key, principal, agentID)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, out, nil
	}
}

//trstctl:mutation
func (a *API) registerBrokerAgent(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, a.brokerAgentCommand(r, key, func(ctx context.Context, tenantID, key string, principal authz.Principal, agentID string) (any, error) {
		var req brokerAgentRegistrationRequest
		if err := decodeJSON(r, &req); err != nil {
			return nil, errWithStatus(http.StatusBadRequest, err)
		}
		want, err := brokerAgentRegistrationFrom(agentID, req)
		if err != nil {
			return nil, err
		}
		var out brokerAgentResult
		err = a.store.WithBrokerAgent(ctx, tenantID, agentID, func(ctx context.Context) error {
			current, _, known, err := a.currentBrokerAgent(ctx, tenantID, agentID)
			if err != nil {
				return err
			}
			switch {
			case !known && !brokerAgentIDForm.MatchString(agentID):
				return errStatus(http.StatusBadRequest, "an agent ID has at most 128 letters, digits, dots, dashes, underscores, colons or @ signs, and starts with a letter or digit")
			case current.State == store.BrokerAgentActive && current.AgentID != agentID:
				return errStatus(http.StatusConflict, fmt.Sprintf("agent ID %q differs only in spelling from an ID that is in use", agentID))
			}
			if known {
				if err := mayEndIdentities(principal, tenantID); err != nil {
					return err
				}
			}
			want := want
			if want.TrustSource, err = a.brokerAgentTrustSource(ctx, tenantID, current, want); err != nil {
				return err
			}
			if !sameBrokerRegistration(current, want) {
				action := projections.BrokerAgentActionRegister
				if known {
					action = projections.BrokerAgentActionChange
				}
				review := map[bool]string{true: "Change", false: "Register"}[known] + " agent " + oneline.Text(agentID, brokerAgentReviewMax)
				asked, err := a.askedRegistration(ctx, tenantID, want, current, known)
				if err != nil {
					return err
				}
				approval, err := a.brokerAgentApproval(ctx, tenantID, key, principal, action, want, review, asked,
					"register an agent for a workload", current, "registered")
				if err != nil {
					return err
				}
				if err := a.orch.RecordBrokerAgentRegistered(ctx, tenantID, projections.BrokerAgentRegistered{
					Registration: want, UpdatedBy: principal.Subject, Approval: approval}); err != nil {
					return approvalAPIError(err)
				}
			}
			agent, _, err := a.store.GetBrokerAgent(ctx, tenantID, agentID)
			if err != nil {
				return err
			}
			// A certificate of the workload that no longer holds the ID still
			// names the agent, so it ends now.
			revoked, err := a.revokeBrokerAgentCertificates(ctx, tenantID, key, principal, agentID, "affiliationChanged", agent.OwnsIssuance)
			if err != nil {
				return err
			}
			out = brokerAgentResult{Agent: viewBrokerAgent(agent), RevokedCertificates: revoked, Runs: []string{}, Sessions: []brokerAgentSessionEnded{}}
			// So does the access that it was given under the ID. A repeat of the command finds
			// the binding changed already, and then the certificates it had still show it.
			former := known && current.State == store.BrokerAgentActive && current.Method != "" &&
				!agent.Admits(current.Method, current.Subject, current.Issuer, current.TrustSource)
			if former || revoked > 0 {
				out.Runs, out.Sessions, err = a.endAgentAccess(ctx, tenantID, agent.AgentID, principal.Subject, "affiliationChanged", key)
			}
			return err
		})
		return out, err
	}))
}

//trstctl:mutation
func (a *API) releaseBrokerAgent(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, a.brokerAgentCommand(r, key, func(ctx context.Context, tenantID, key string, principal authz.Principal, agentID string) (any, error) {
		var req brokerAgentEndRequest
		if err := decodeJSON(r, &req); err != nil {
			return nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if !crypto.IsRevocationActionReason(reason) || len(req.AlsoAgentIDs) > 0 {
			return nil, errStatus(http.StatusBadRequest, "give one RFC 5280 revocation reason, such as affiliationChanged or keyCompromise")
		}
		if err := mayEndIdentities(principal, tenantID); err != nil {
			return nil, err
		}
		var out brokerAgentResult
		err := a.store.WithBrokerAgent(ctx, tenantID, agentID, func(ctx context.Context) error {
			current, _, known, err := a.currentBrokerAgent(ctx, tenantID, agentID)
			if err != nil {
				return err
			}
			if !known {
				return errStatus(http.StatusNotFound, "agent not found")
			}
			if current.State != store.BrokerAgentReleased {
				ended := projections.BrokerAgentEnded{AgentID: current.AgentID, Reason: reason}
				approval, err := a.brokerAgentApproval(ctx, tenantID, key, principal, projections.BrokerAgentActionRelease, ended,
					"Release agent "+oneline.Text(current.AgentID, brokerAgentReviewMax)+" and withdraw its certificates", askedRelease(current, reason), reason,
					current, store.BrokerAgentReleased)
				if err != nil {
					return err
				}
				ended.UpdatedBy, ended.Approval = principal.Subject, approval
				if err := a.orch.RecordBrokerAgentReleased(ctx, tenantID, ended); err != nil {
					return approvalAPIError(err)
				}
			}
			revoked, err := a.revokeBrokerAgentCertificates(ctx, tenantID, key, principal, agentID, reason, nil)
			if err != nil {
				return err
			}
			runs, sessions, err := a.endAgentAccess(ctx, tenantID, current.AgentID, principal.Subject, reason, key)
			if err != nil {
				return err
			}
			agent, _, err := a.store.GetBrokerAgent(ctx, tenantID, agentID)
			out = brokerAgentResult{Agent: viewBrokerAgent(agent), RevokedCertificates: revoked, Runs: runs, Sessions: sessions}
			return err
		})
		return out, err
	}))
}

//trstctl:mutation
func (a *API) withdrawBrokerAgent(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, key, a.brokerAgentCommand(r, key, func(ctx context.Context, tenantID, key string, principal authz.Principal, agentID string) (any, error) {
		var req brokerAgentEndRequest
		if err := decodeJSON(r, &req); err != nil {
			return nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if !crypto.IsRevocationActionReason(reason) {
			return nil, errStatus(http.StatusBadRequest, "a revocation reason is required: use an RFC 5280 reason such as keyCompromise or cessationOfOperation")
		}
		if err := mayEndIdentities(principal, tenantID); err != nil {
			return nil, err
		}
		also, err := brokerAgentValues(req.AlsoAgentIDs, "also_agent_ids")
		if err != nil {
			return nil, err
		}
		ids := append([]string{agentID}, slices.DeleteFunc(also, func(id string) bool { return id == agentID })...)
		// Every ID is read before any is withdrawn, so a mistyped one stops the
		// command while nothing has changed.
		current := make([]store.BrokerAgent, len(ids))
		done := true
		for i, id := range ids {
			agent, _, known, err := a.currentBrokerAgent(ctx, tenantID, id)
			if err != nil {
				return nil, err
			}
			if !known {
				return nil, errStatus(http.StatusNotFound, fmt.Sprintf("agent %q not found", id))
			}
			current[i] = agent
			done = done && agent.State == store.BrokerAgentWithdrawn
		}
		var approval *store.OperationApprovalUse
		command := projections.BrokerAgentEnded{AgentID: current[0].AgentID, Reason: reason, AlsoAgentIDs: ids[1:]}
		if !done {
			var asked approvalresource.Asked
			for i, agent := range current {
				name := fmt.Sprintf("agent %d of %d", i+1, len(current))
				asked.Add(name, agent.AgentID)
				asked.Add(name+" workload", agent.Subject)
			}
			asked.Add("revocation reason", reason)
			if approval, err = a.brokerAgentApproval(ctx, tenantID, key, principal, projections.BrokerAgentActionWithdraw, command,
				fmt.Sprintf("Withdraw %d %s: %s", len(ids), plural(len(ids), "agent"), oneline.Text(strings.Join(ids, ", "), 3*brokerAgentReviewMax)),
				asked, reason, current[0], store.BrokerAgentWithdrawn); err != nil {
				return nil, err
			}
		}
		// Every withdrawal is recorded before any certificate is revoked. A
		// revocation that fails then leaves no agent able to get an identity, and
		// the repeated command needs no new approval: it only revokes what is left.
		for i, id := range ids {
			err := a.store.WithBrokerAgent(ctx, tenantID, id, func(ctx context.Context) error {
				if current[i].State == store.BrokerAgentWithdrawn {
					return nil
				}
				ended := command
				if i > 0 {
					// The one approval is spent by the event of the first agent.
					ended = projections.BrokerAgentEnded{AgentID: current[i].AgentID, Reason: reason}
				} else {
					ended.Approval = approval
				}
				ended.UpdatedBy = principal.Subject
				if err := a.orch.RecordBrokerAgentWithdrawn(ctx, tenantID, ended); err != nil {
					return approvalAPIError(err)
				}
				return nil
			})
			if err != nil {
				return nil, err
			}
		}
		out := brokerAgentWithdrawal{Agents: []brokerAgentView{}}
		for i, id := range ids {
			err := a.store.WithBrokerAgent(ctx, tenantID, id, func(ctx context.Context) error {
				revoked, err := a.revokeBrokerAgentCertificates(ctx, tenantID, key, principal, id, reason, nil)
				if err != nil {
					return err
				}
				out.RevokedCertificates += revoked
				if _, _, err := a.endAgentAccess(ctx, tenantID, current[i].AgentID, principal.Subject, reason, key+":"+googleuuid.NewSHA1(googleuuid.NameSpaceOID, []byte(id)).String()); err != nil {
					return err
				}
				agent, _, err := a.store.GetBrokerAgent(ctx, tenantID, id)
				out.Agents = append(out.Agents, viewBrokerAgent(agent))
				return err
			})
			if err != nil {
				return nil, err
			}
		}
		return out, nil
	}))
}

const brokerAgentWithdrawalGuidance = "requested_agent_ids are the agents that the searched sign-ins asked for, and the agents those asked for in turn. trstctl does not know which sign-in an agent uses unless its registration names it in principals; add the sign-in as requester to search for it. To withdraw them in the same step, send them as also_agent_ids."

func (a *API) previewBrokerAgentWithdrawal(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, ErrBrokerUnavailable)
		return
	}
	ctx := r.Context()
	agent, _, known, err := a.currentBrokerAgent(ctx, tenantID, strings.TrimSpace(r.PathValue("agent_id")))
	if err == nil && !known {
		err = errStatus(http.StatusNotFound, "agent not found")
	}
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := brokerAgentWithdrawalPreview{Agent: viewBrokerAgent(agent), RequestedAgentIDs: []string{}, Guidance: brokerAgentWithdrawalGuidance}
	live, err := a.store.ListLiveBrokerAgentCertificates(ctx, tenantID, agent.AgentID, a.brokerAgentOwner(tenantID, agent.AgentID),
		"", time.Now().UTC(), 1000)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out.LiveCertificates = len(live)
	search := append([]string{agent.AgentID}, agent.Principals...)
	if requester := strings.TrimSpace(r.URL.Query().Get("requester")); requester != "" {
		search = append(search, requester)
	}
	seen := map[string]bool{agent.AgentID: true}
	for depth := 0; depth < brokerAgentRequestedDepth && len(search) > 0; depth++ {
		out.SearchedRequesters = append(out.SearchedRequesters, search...)
		found, err := a.store.BrokerAgentRequestedBy(ctx, tenantID, search, time.Now().UTC())
		if err != nil {
			a.writeError(w, err)
			return
		}
		search = nil
		for _, id := range found {
			if seen[id] {
				continue
			}
			seen[id] = true
			out.RequestedAgentIDs = append(out.RequestedAgentIDs, id)
			child, _, err := a.store.GetBrokerAgent(ctx, tenantID, id)
			if err != nil {
				a.writeError(w, err)
				return
			}
			search = append(append(search, id), child.Principals...)
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}
