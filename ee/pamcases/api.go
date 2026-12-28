// SPDX-License-Identifier: LicenseRef-trstctl-EE

package pamcases

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
)

var idSpace = uuid.MustParse("5f0f9a5e-7a2e-4c6b-9a57-2d9d3c2f4b11")

// commandID names one change, so that the same request sent again after a stop
// in the middle is made once. It is bound to the person who sends it.
func commandID(tenantID, subject string, r *http.Request) string {
	return uuid.NewSHA1(idSpace, []byte(tenantID+"\x00"+subject+"\x00"+r.Method+" "+r.URL.Path+"\x00"+r.Header.Get("Idempotency-Key"))).String()
}

func apiError(err error) error {
	var said refusal
	if errors.As(err, &said) {
		return api.ErrStatus(said.status, said.sentence)
	}
	return err
}

// caller reads the person and their rights of this moment from the request.
func caller(a *api.API, r *http.Request, tenantID, subject string) Caller {
	// Deny rules judge the address of the route that owns the data, so that a
	// rule written for it holds in a case too.
	at := func(method, path string, perm authz.Permission) bool {
		own := r.Clone(r.Context())
		own.Method, own.URL.Path, own.URL.RawPath = method, path, ""
		return a.Permits(own, tenantID, perm)
	}
	session := func(may func(method, path string, perm authz.Permission) bool) func(string, Right) bool {
		return func(id string, right Right) bool {
			base := "/api/v1/access/sessions/" + id
			method, path, perm := http.MethodGet, base, authz.AccessRead
			switch right {
			case RightRead:
				path, perm = base+"/recording/frames", authz.RecordingsRead
			case RightExport:
				path, perm = base+"/recording/export", authz.RecordingsExport
			case RightHold:
				method, path, perm = http.MethodPost, base+"/recording/legal-hold", authz.RecordingsExport
			case RightRelease:
				method, path, perm = http.MethodDelete, base+"/recording/legal-hold", authz.RecordingsExport
			}
			return may(method, path, perm)
		}
	}
	return Caller{Tenant: tenantID, Subject: subject,
		Other: func(other string) (func(string, Right) bool, bool, error) {
			principal, known, err := a.MemberPrincipal(r.Context(), tenantID, other)
			if err != nil || !known {
				return nil, false, err
			}
			return session(func(method, path string, perm authz.Permission) bool {
				own := r.Clone(r.Context())
				own.Method, own.URL.Path, own.URL.RawPath = method, path, ""
				return a.PrincipalPermits(own, principal, perm)
			}), true, nil
		},
		Route:   func(path string, perm authz.Permission) bool { return at(http.MethodGet, path, perm) },
		Can:     func(p authz.Permission) bool { return a.Permits(r, tenantID, p) },
		Session: session(at)}
}

// ServePAMCases implements api.PAMCaseService. The route has checked the
// caller's permission; the service checks the case and each session again.
func (s *Service) ServePAMCases(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	subject, err := api.AuthenticatedPrincipalSubject(r.Context())
	if err != nil {
		a.WriteProblemUnauthorized(w)
		return
	}
	who := caller(a, r, tenantID, subject)
	id := r.PathValue("id")
	if id != "" {
		parsed, err := uuid.Parse(id)
		if err != nil {
			a.WriteError(w, apiError(errNoCase))
			return
		}
		id = parsed.String()
	}
	session := r.PathValue("session")
	if session != "" {
		parsed, err := uuid.Parse(session)
		if err != nil {
			a.WriteError(w, apiError(errNoSession))
			return
		}
		session = parsed.String()
	}
	command := commandID(tenantID, subject, r)
	read := func(out any, err error) {
		if err != nil {
			a.WriteError(w, apiError(err))
			return
		}
		a.WriteJSON(w, http.StatusOK, out)
	}
	// done answers a change with the case as the caller now reads it.
	done := func(status int, caseID string, do func(context.Context) error) {
		a.Mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, _ string) (int, any, error) {
			if err := do(ctx); err != nil {
				return 0, nil, apiError(err)
			}
			return status, api.PAMCaseChanged{ID: caseID}, nil
		})
	}
	decode := func(into any) bool {
		if err := api.DecodeJSONStrict(r, into); err != nil {
			a.WriteError(w, api.ErrWithStatus(http.StatusBadRequest, err))
			return false
		}
		return true
	}
	ctx := r.Context()
	switch op {
	case "listPAMCases":
		read(s.List(ctx, who))
	case "openPAMCase":
		var in api.PAMCaseOpenRequest
		if decode(&in) {
			done(http.StatusCreated, command, func(ctx context.Context) error { return s.Open(ctx, who, command, in) })
		}
	case "getPAMCase":
		read(s.Get(ctx, who, id))
	case "setPAMCasePerson":
		var in api.PAMCasePersonRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.SetPerson(ctx, who, id, command, in) })
		}
	case "linkPAMCaseSession":
		var in api.PAMCaseSessionRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.Link(ctx, who, id, command, in.SessionID) })
		}
	case "unlinkPAMCaseSession":
		done(http.StatusOK, id, func(ctx context.Context) error { return s.Unlink(ctx, who, id, command, session) })
	case "addPAMCaseEvidence":
		a.MutateWithBodyLimit(w, r, r.Header.Get("Idempotency-Key"), 32<<20, func(ctx context.Context, _ string) (int, any, error) {
			var in api.PAMCaseEvidenceRequest
			if err := api.DecodeJSONStrict(r, &in); err != nil {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "Choose the file that the recording export saved, at most 32 MiB.")
			}
			if err := s.AddEvidence(ctx, who, id, command, in); err != nil {
				return 0, nil, apiError(err)
			}
			return http.StatusOK, api.PAMCaseChanged{ID: id}, nil
		})
	case "getPAMCaseTimeline":
		read(s.Timeline(ctx, who, id, strings.EqualFold(r.URL.Query().Get("output"), "true")))
	case "addPAMCaseLine":
		var in api.PAMCaseLineRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.AddLine(ctx, who, id, command, in) })
		}
	case "listPAMCaseNotes":
		read(s.Notes(ctx, who, id))
	case "addPAMCaseNote":
		var in api.PAMCaseNoteRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.AddNote(ctx, who, id, command, in) })
		}
	case "holdPAMCaseRecordings", "releasePAMCaseHolds":
		a.Mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, _ string) (int, any, error) {
			only := strings.TrimSpace(r.URL.Query().Get("session_id"))
			var out api.PAMCaseHoldList
			var err error
			if op == "holdPAMCaseRecordings" {
				out, err = s.Hold(ctx, who, id, command, only)
			} else {
				out, err = s.Release(ctx, who, id, only, func(sessionID string) error {
					return a.DecideHoldRelease(ctx, tenantID, r, sessionID, "the recording of session "+sessionID)
				})
			}
			return http.StatusOK, out, apiError(err)
		})
	case "submitPAMCase":
		var in api.PAMCaseSubmitRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.Submit(ctx, who, id, command, in) })
		}
	case "reviewPAMCase":
		var in api.PAMCaseReviewRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.Review(ctx, who, id, command, in) })
		}
	case "reopenPAMCase":
		var in api.PAMCaseReopenRequest
		if decode(&in) {
			done(http.StatusOK, id, func(ctx context.Context) error { return s.Reopen(ctx, who, id, command, in.Reason) })
		}
	case "exportPAMCase":
		read(s.Export(ctx, who, id, r.URL.Query().Get("recipient")))
	default:
		a.WriteError(w, api.ErrStatus(http.StatusNotFound, "There is no such case."))
	}
}
