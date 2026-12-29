// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/tenancy"
)

type ssoPersonResponse struct {
	Subject         string    `json:"subject"`
	DisplayName     string    `json:"display_name"`
	Email           string    `json:"email"`
	Method          string    `json:"method"`
	Roles           []string  `json:"roles"`
	RolesFrom       string    `json:"roles_from"`
	FirstSignedInAt time.Time `json:"first_signed_in_at"`
	LastSignedInAt  time.Time `json:"last_signed_in_at"`
	HasOpenSession  bool      `json:"has_open_session"`
	AccessRemoved   bool      `json:"access_removed"`
	// ProviderAskedAt and ProviderAnswer say when the source of their sign-in
	// was asked last and what it said: yes, refused, expired, silent or
	// not_possible. Absent for somebody nobody has asked about.
	ProviderAskedAt *time.Time `json:"provider_asked_at,omitempty"`
	ProviderAnswer  string     `json:"provider_answer,omitempty"`
	ProviderDetail  string     `json:"provider_detail,omitempty"`
}

type ssoPersonListResponse struct {
	Items      []ssoPersonResponse `json:"items"`
	NextCursor string              `json:"next_cursor"`
}

type ssoSessionsEndedResponse struct {
	Subject string `json:"subject"`
}

// listSSOPeople lists the people who signed in through an identity provider
// or a directory, the most recent sign-in first.
func (a *API) listSSOPeople(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	afterAt, afterSubject, err := ssoPeopleCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
		return
	}
	people, err := a.store.ListSSOPeople(r.Context(), tenantID, afterAt, afterSubject, limit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	refs := make([]string, 0, len(people))
	for _, p := range people {
		refs = append(refs, privacy.SubjectRef(tenantID, p.Subject))
	}
	answers, err := a.store.SignInAnswers(r.Context(), tenantID, refs)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]ssoPersonResponse, 0, len(people))
	for _, p := range people {
		roles := p.Roles
		if roles == nil {
			roles = []string{}
		}
		item := ssoPersonResponse{
			Subject: p.Subject, DisplayName: p.DisplayName, Email: p.Email, Method: p.Method, Roles: roles,
			RolesFrom: p.RolesFrom, FirstSignedInAt: p.FirstSignedInAt.UTC(), LastSignedInAt: p.LastSignedInAt.UTC(),
			HasOpenSession: p.HasOpenSession, AccessRemoved: p.AccessRemoved,
		}
		if answer, ok := answers[privacy.SubjectRef(tenantID, p.Subject)]; ok {
			asked := answer.AskedAt.UTC()
			item.ProviderAskedAt, item.ProviderAnswer, item.ProviderDetail = &asked, answer.Answer, answer.Detail
		}
		items = append(items, item)
	}
	next := ""
	if len(people) == limit {
		last := people[len(people)-1]
		next = encodeAccessCursor(strconv.FormatInt(last.LastSignedInAt.UnixMicro(), 10) + "|" + last.Subject)
	}
	a.writeJSON(w, http.StatusOK, ssoPersonListResponse{Items: items, NextCursor: next})
}

func ssoPeopleCursor(c string) (time.Time, string, error) {
	if c == "" {
		return time.Time{}, "", nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", err
	}
	micros, subject, found := strings.Cut(string(raw), "|")
	n, err := strconv.ParseInt(micros, 10, 64)
	if !found || err != nil {
		return time.Time{}, "", errStatus(http.StatusBadRequest, "invalid cursor")
	}
	return time.UnixMicro(n).UTC(), subject, nil
}

// endSSOPersonSessions ends every open browser session of one person who
// signed in through a provider. It does not remove their access: they can
// sign in again. Offboarding the member does that.
//
//trstctl:mutation
func (a *API) endSSOPersonSessions(w http.ResponseWriter, r *http.Request) {
	subject := strings.TrimSpace(r.PathValue("subject"))
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if subject == "" || len(subject) > 1024 {
			return 0, nil, errStatus(http.StatusBadRequest, "a person's subject is required and limited to 1024 bytes")
		}
		known, err := a.store.SSOPersonKnown(ctx, tenantID, subject)
		if err != nil {
			return 0, nil, err
		}
		if !known {
			return 0, nil, errStatus(http.StatusNotFound, "this person has not signed in through an identity provider")
		}
		if err := a.orch.EndSSOSessions(ctx, tenantID, subject, time.Now()); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, ssoSessionsEndedResponse{Subject: subject}, nil
	})
}

// recordSSOSignIn appends one event for a completed sign-in that is not a
// local one, naming the roles the person holds and where they come from.
func (a *API) recordSSOSignIn(ctx context.Context, claims auth.Claims, tenantID string, signInRoles []string, source string) error {
	if a.store == nil || a.orch == nil || source == "" || source == "local" {
		return nil
	}
	memberRoles, status, bound, found, pending, err := a.store.MemberSessionAuthorityWithSource(ctx, tenantID, claims.Subject)
	if err != nil {
		return err
	}
	roles := effectiveBrowserRoles(auth.Session{Roles: signInRoles, Source: source}, memberRoles, status, bound, found, pending)
	from := projections.SSORolesFromGroupRule
	if found && namesRole(memberRoles) {
		from = projections.SSORolesFromMemberRecord
	}
	err = a.orch.RecordSSOSignIn(ctx, tenantID, projections.SSOSignInSucceeded{
		Subject: claims.Subject, DisplayName: claims.Name, Email: claims.Email, Method: claims.Method,
		Roles: roles, RolesFrom: from, At: time.Now(),
	})
	var stopped *tenancy.Stopped
	if !errors.As(err, &stopped) && errors.Is(err, tenancy.ErrServiceUnavailable) {
		return errStatus(http.StatusForbidden, tenancy.ErrServiceUnavailable.Error())
	}
	return err
}
