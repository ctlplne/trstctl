// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// WithContactResolver gives the API the rule that finds the people an owner record names. The
// resolver also says whether a channel for personal mail exists.
func WithContactResolver(resolve func() *notify.ExpiryOwners) Option {
	return func(c *config) { c.contactResolver = resolve }
}

func (a *API) contacts() *notify.ExpiryOwners {
	if a.contactResolver != nil {
		if resolver := a.contactResolver(); resolver != nil {
			return resolver
		}
	}
	return notify.NewContactResolver(a.store, nil)
}

// ownerAcceptance gives the standing of each owner record that can name a person.
func (a *API) ownerAcceptance(ctx context.Context, tenantID string, ids []string) (map[string]string, error) {
	var out map[string]string
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = a.store.OwnerAcceptanceTx(ctx, tx, tenantID, ids)
		return err
	})
	return out, err
}

// askNamedPeople is askPeopleOf for a caller that holds only the ID of the owner record.
func (a *API) askNamedPeople(ctx context.Context, tenantID, ownerID string) {
	owner, err := a.store.GetOwner(ctx, tenantID, ownerID)
	if err != nil {
		slog.Warn("could not ask the people an owner record names", slog.String("tenant_id", tenantID), slog.String("owner_id", ownerID), slog.String("error", err.Error()))
		return
	}
	a.askPeopleOf(ctx, tenantID, owner)
}

// askPeopleOf asks the people an owner record names who were never asked, once the record answers
// for something: when it is written, when something is assigned to it, and when a site or another
// identity is set up under it. That change has already happened, so a request that fails here is
// logged and not returned; the administrator's "ask everybody" action repeats it.
func (a *API) askPeopleOf(ctx context.Context, tenantID string, owner store.Owner) {
	if !owner.NamesPeople() {
		return
	}
	subject, err := requestPrincipalSubject(ctx)
	if err == nil {
		_, err = a.orch.AskOwnerRoles(ctx, tenantID, owner.ID, subject, a.contacts(), orchestrator.AskOptions{})
	}
	if err != nil {
		slog.Warn("could not ask the people an owner record names", slog.String("tenant_id", tenantID), slog.String("owner_id", owner.ID), slog.String("error", err.Error()))
	}
}

// The rights a person needs to answer for a role.
var answerRights = []authz.Permission{authz.NotificationsRead, authz.NotificationsWrite}

// The states one person can be in for a role, and the one that speaks for a record.
const (
	roleAccepted    = store.AcceptanceAccepted
	roleDeclined    = store.AcceptanceDeclined
	roleNotAnswered = store.AcceptanceNotAnswered
	roleOffboarded  = store.AcceptanceOffboarded
	roleNotAsked    = store.AcceptanceNotAsked
	roleNobody      = "nobody_to_ask"
)

// problemCannotAnswer is the problem of a person who is named and has an account but lacks a
// right to answer.
const problemCannotAnswer = "cannot_answer"

// repairs maps each problem to the closed word of the action that repairs it.
var repairs = map[string]string{
	notify.ProblemNoAddress:     "set_address",
	notify.ProblemNoAccount:     "invite_person",
	notify.ProblemSharedAddress: "use_personal_address",
	notify.ProblemOffboarded:    "choose_another_person",
	notify.ProblemAddressBarred: "use_allowed_address",
	problemCannotAnswer:         "grant_rights",
}

type ownerRolePerson struct {
	Role          string     `json:"role"`
	Name          string     `json:"name"`
	DisplayName   string     `json:"display_name,omitempty"`
	State         string     `json:"state"`
	Since         *time.Time `json:"since,omitempty"`
	AnsweredAt    *time.Time `json:"answered_at,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	Problem       string     `json:"problem,omitempty"`
	Repair        string     `json:"repair,omitempty"`
	MissingRights []string   `json:"missing_rights,omitempty"`
	// Mine marks the person who is asking: only they can answer for the role.
	Mine bool `json:"mine,omitempty"`
}

type ownerResponsibility struct {
	OwnerID string            `json:"owner_id"`
	State   string            `json:"state"`
	Assets  int               `json:"assets"`
	Names   []string          `json:"asset_names,omitempty"`
	Mail    string            `json:"mail"`
	People  []ownerRolePerson `json:"people"`
}

// roleStanding is the state of one person: what they answered, or why nobody can ask them.
func roleStanding(p notify.NamedPerson, answers map[string]store.OwnerRoleAnswer, missing []string) ownerRolePerson {
	out := ownerRolePerson{Role: p.Role, Name: p.Name, DisplayName: p.DisplayName}
	switch {
	case p.Problem != "":
		out.Problem = p.Problem
	case len(missing) > 0:
		out.Problem, out.MissingRights = problemCannotAnswer, missing
	}
	if out.Problem != "" {
		out.Repair = repairs[out.Problem]
		out.State = roleNobody
		if out.Problem == notify.ProblemOffboarded {
			out.State = roleOffboarded
		}
		return out
	}
	answer, ok := answers[p.Role+"/"+p.PersonRef]
	switch {
	case !ok:
		out.State = roleNotAsked
	case answer.State == "accepted":
		out.State, out.AnsweredAt = roleAccepted, answer.AnsweredAt
	case answer.State == "declined":
		out.State, out.AnsweredAt, out.Reason = roleDeclined, answer.AnsweredAt, answer.Reason
	default:
		out.State = roleNotAnswered
		since := answer.AskedAt
		out.Since = &since
	}
	return out
}

// recordStanding is the state that speaks for the owner record: the responsible person's, or,
// for a record that names none, a deputy's who accepted, else the most urgent of theirs.
func recordStanding(people []ownerRolePerson) string {
	var spokesmen []ownerRolePerson
	for _, p := range people {
		if p.Role == notify.RoleOwner {
			spokesmen = append(spokesmen, p)
		}
	}
	if len(spokesmen) == 0 {
		spokesmen = people
	}
	rank := []string{roleAccepted, roleDeclined, roleNotAnswered, roleNotAsked, roleOffboarded, roleNobody}
	best := roleNobody
	for _, p := range spokesmen {
		if p.State == roleAccepted {
			return roleAccepted
		}
		for _, state := range rank {
			if p.State == state && indexOf(rank, state) < indexOf(rank, best) {
				best = state
			}
		}
	}
	return best
}

func indexOf(list []string, s string) int {
	for i, v := range list {
		if v == s {
			return i
		}
	}
	return len(list)
}

// missingRights lists which rights to answer the roles do not give. A member with no directory
// role relies on sign-in claims and is not held back here.
func (a *API) missingRights(ctx context.Context, tenantID string, people []notify.NamedPerson) map[string][]string {
	var names []string
	for _, p := range people {
		names = append(names, p.Roles...)
	}
	resolved, err := a.resolveRoles(ctx, tenantID, names)
	out := map[string][]string{}
	if err != nil {
		return out
	}
	for _, p := range people {
		if !p.Eligible() || !namesRole(p.Roles) {
			continue
		}
		for _, right := range answerRights {
			granted := false
			for _, name := range p.Roles {
				if resolved[strings.TrimSpace(name)].Allows(right) {
					granted = true
				}
			}
			if !granted {
				out[p.PersonRef] = append(out[p.PersonRef], string(right))
			}
		}
	}
	return out
}

func (a *API) ownerResponsibilityView(ctx context.Context, tenantID string, owner store.Owner) (ownerResponsibility, error) {
	callerRef := ""
	if subject, err := requestPrincipalSubject(ctx); err == nil {
		callerRef = privacyref.SubjectRef(tenantID, subject)
	}
	resolver := a.contacts()
	var people []notify.NamedPerson
	var answers []store.OwnerRoleAnswer
	var responsibility store.OwnerResponsibility
	err := a.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if people, err = resolver.NamedPeopleTx(ctx, tx, tenantID, owner); err != nil {
			return err
		}
		if answers, err = a.store.ListOwnerRoleAnswersTx(ctx, tx, tenantID, owner.ID); err != nil {
			return err
		}
		responsibility, err = a.store.OwnerResponsibilityTx(ctx, tx, tenantID, owner.ID)
		return err
	})
	if err != nil {
		return ownerResponsibility{}, err
	}
	known := make(map[string]store.OwnerRoleAnswer, len(answers))
	for _, answer := range answers {
		known[answer.Role+"/"+answer.PersonRef] = answer
	}
	missing := a.missingRights(ctx, tenantID, people)
	out := ownerResponsibility{OwnerID: owner.ID, Assets: responsibility.Total(), Names: responsibility.Names,
		Mail: "console_only", People: make([]ownerRolePerson, 0, len(people))}
	if resolver.Mails() {
		out.Mail = "mail"
	}
	for _, p := range people {
		standing := roleStanding(p, known, missing[p.PersonRef])
		standing.Mine = p.Eligible() && p.PersonRef == callerRef
		out.People = append(out.People, standing)
	}
	out.State = recordStanding(out.People)
	return out, nil
}

func (a *API) getOwnerResponsibility(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	owner, err := a.store.GetOwner(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	view, err := a.ownerResponsibilityView(r.Context(), tenantID, owner)
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, view)
}

type ownerRoleAnswerRequest struct {
	Role   string `json:"role,omitempty"`
	Answer string `json:"answer"`
	Reason string `json:"reason,omitempty"`
}

type ownerRoleAnswerResponse struct {
	ownerResponsibility
	AssignedBy string `json:"assigned_by,omitempty"`
	Told       bool   `json:"told"`
}

//trstctl:mutation
func (a *API) answerOwnerRole(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	ownerID := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownerRoleAnswerRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if req.Role != "" && req.Role != projections.OwnerRoleOwner && req.Role != projections.OwnerRoleBackup {
			return 0, nil, errStatus(http.StatusBadRequest, "role is owner or backup")
		}
		subject, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		result, err := a.orch.AnswerOwnerRole(ctx, tenantID, ownerID, subject, req.Role, req.Answer, req.Reason, a.contacts())
		switch {
		case errors.Is(err, orchestrator.ErrNotNamedPerson):
			return 0, nil, errStatus(http.StatusForbidden, "Only the person this owner record names can answer for their role. An administrator cannot answer for somebody else.")
		case store.IsNotFound(err):
			return 0, nil, errStatus(http.StatusNotFound, "owner not found")
		case err != nil:
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		owner, err := a.store.GetOwner(ctx, tenantID, ownerID)
		if err != nil {
			return 0, nil, err
		}
		view, err := a.ownerResponsibilityView(ctx, tenantID, owner)
		return http.StatusOK, ownerRoleAnswerResponse{ownerResponsibility: view, AssignedBy: result.AssignedBy, Told: result.Told}, err
	})
}

type ownerRoleAskRequest struct {
	OwnerID string `json:"owner_id,omitempty"`
}

type ownerRoleAskResponse struct {
	Asked  int `json:"asked"`
	Owners int `json:"owners"`
}

// maxOwnersAsked bounds one "ask everybody" action; a larger estate repeats it.
const maxOwnersAsked = 500

//trstctl:mutation
func (a *API) askOwnerRoles(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req ownerRoleAskRequest
		if err := decodeJSONWithLimitOptionsEmpty(r, &req, 1<<12, true, true); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		subject, err := requestPrincipalSubject(ctx)
		if err != nil {
			return 0, nil, err
		}
		ids := []string{req.OwnerID}
		if req.OwnerID == "" {
			owners, err := a.store.ListOwnersPage(ctx, tenantID, store.ZeroUUID, maxOwnersAsked)
			if err != nil {
				return 0, nil, err
			}
			ids = ids[:0]
			for _, o := range owners {
				ids = append(ids, o.ID)
			}
		}
		out := ownerRoleAskResponse{Owners: len(ids)}
		for _, id := range ids {
			n, err := a.orch.AskOwnerRoles(ctx, tenantID, id, subject, a.contacts(), orchestrator.AskOptions{Everybody: true, Named: req.OwnerID != ""})
			if store.IsNotFound(err) {
				return 0, nil, errStatus(http.StatusNotFound, "owner not found")
			}
			if err != nil {
				return 0, nil, err
			}
			out.Asked += n
		}
		return http.StatusOK, out, nil
	})
}

type ownerRoleRequest struct {
	OwnerID    string    `json:"owner_id"`
	OwnerName  string    `json:"owner_name"`
	Role       string    `json:"role"`
	Since      time.Time `json:"since"`
	AssignedBy string    `json:"assigned_by,omitempty"`
	Assets     int       `json:"assets"`
	AssetNames []string  `json:"asset_names,omitempty"`
	Other      string    `json:"other,omitempty"`
}

type ownerRoleRequestList struct {
	Items []ownerRoleRequest `json:"items"`
}

// listOwnerRoleRequests shows the caller what they were asked and have not answered. It reads
// only the caller's own requests, and checks each against the owner record as it is now.
func (a *API) listOwnerRoleRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	subject, err := requestPrincipalSubject(r.Context())
	if err != nil {
		a.writeError(w, err)
		return
	}
	ref := privacyref.SubjectRef(tenantID, subject)
	resolver := a.contacts()
	out := ownerRoleRequestList{Items: []ownerRoleRequest{}}
	err = a.store.WithTenant(r.Context(), tenantID, func(tx pgx.Tx) error {
		pending, err := a.store.ListOwnerRolesOfPersonTx(r.Context(), tx, tenantID, ref)
		if err != nil {
			return err
		}
		for _, p := range pending {
			owner, err := a.store.GetOwnerTx(r.Context(), tx, tenantID, p.OwnerID)
			if store.IsNotFound(err) {
				continue
			}
			if err != nil {
				return err
			}
			people, err := resolver.NamedPeopleTx(r.Context(), tx, tenantID, owner)
			if err != nil {
				return err
			}
			item, named := ownerRoleRequestOf(p, owner, people)
			if !named {
				continue
			}
			if item.AssignedBy, _, _, err = a.store.MemberByRefTx(r.Context(), tx, tenantID, p.AskedByRef); err != nil {
				return err
			}
			responsibility, err := a.store.OwnerResponsibilityTx(r.Context(), tx, tenantID, owner.ID)
			if err != nil {
				return err
			}
			item.Assets, item.AssetNames = responsibility.Total(), responsibility.Names
			out.Items = append(out.Items, item)
		}
		return nil
	})
	if err != nil {
		a.writeError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a.writeJSON(w, http.StatusOK, out)
}

// ownerRoleRequestOf checks that the person is still named for the role they were asked about
// and finds the other person of the pair: the deputy of the owner, or the owner of a deputy.
func ownerRoleRequestOf(p store.OwnerRoleAnswer, owner store.Owner, people []notify.NamedPerson) (ownerRoleRequest, bool) {
	item := ownerRoleRequest{OwnerID: owner.ID, OwnerName: owner.Name, Role: p.Role, Since: p.AskedAt}
	named := false
	for _, person := range people {
		if person.Eligible() && person.PersonRef == p.PersonRef && person.Role == p.Role {
			named = true
		}
	}
	for _, person := range people {
		if person.Eligible() && person.Role != p.Role && item.Other == "" {
			item.Other = person.DisplayName
			if item.Other == "" {
				item.Other = person.Email
			}
		}
	}
	return item, named
}
