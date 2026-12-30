// SPDX-License-Identifier: BUSL-1.1

package adcsforests

import (
	"context"
	"net/http"
	"strconv"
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

// ForestView is a forest as the API answers it.
type ForestView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	DNSName         string     `json:"dns_name"`
	SourceID        string     `json:"source_id"`
	RelayID         string     `json:"relay_id,omitempty"`
	CAConfigs       []string   `json:"ca_configs"`
	Reach           Reach      `json:"reach"`
	ScheduleEnabled bool       `json:"schedule_enabled"`
	Reading         bool       `json:"reading"`
	Certificates    *int       `json:"certificates,omitempty"`
	LastReadAt      *time.Time `json:"last_read_at,omitempty"`
	Trusts          []Trust    `json:"trusts,omitempty"`
	TrustError      string     `json:"trust_error,omitempty"`
	Rejected        int        `json:"rows_rejected,omitempty"`
}

func (s *Service) view(ctx context.Context, tenantID string, f Forest, readAgents, detail bool) (ForestView, error) {
	out := ForestView{ID: f.ID, Name: f.Name, DNSName: f.DNSName, SourceID: f.SourceID, CAConfigs: nonNil(f.CAConfigs),
		ScheduleEnabled: f.ScheduleEnabled, Reading: f.ReadID != "", LastReadAt: f.OKAt, TrustError: f.TrustError, Rejected: f.Rejected}
	if readAgents {
		out.RelayID = f.RelayID
	}
	var err error
	if out.Reach, err = s.reachOf(ctx, tenantID, f); err != nil {
		return out, err
	}
	// A forest never read has no count: nothing known is not zero.
	if f.OKAt != nil {
		ledger, err := s.ledger(ctx, tenantID, f.ID, "")
		if err != nil {
			return out, err
		}
		n := len(ledger)
		out.Certificates = &n
	}
	if detail {
		out.Trusts, err = s.trusts(ctx, tenantID, f.ID)
	}
	return out, err
}

// ServeADCSForests implements api.ADCSForestsService. The route has already
// checked the caller's permission.
func (s *Service) ServeADCSForests(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	ctx := r.Context()
	subject, err := api.AuthenticatedPrincipalSubject(ctx)
	if err != nil {
		a.WriteProblemUnauthorized(w)
		return
	}
	ids := map[string]string{}
	for _, name := range []string{"id", "group"} {
		if raw := r.PathValue(name); raw != "" {
			parsed, err := uuid.Parse(raw)
			if err != nil {
				a.WriteError(w, apiError(ErrNotFound))
				return
			}
			ids[name] = parsed.String()
		}
	}
	id, group := ids["id"], ids["group"]
	readAgents := a.Permits(r, tenantID, authz.AgentsRead)
	forest := func(ctx context.Context, f Forest, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		return s.view(ctx, tenantID, f, readAgents, true)
	}
	change := func(status int, do func(ctx context.Context) (any, error)) {
		mutate := a.MutateDurable
		switch op {
		case "addADCSForest", "removeADCSForest", "setADCSForestSchedule", "readADCSForest":
			mutate = a.MutateADCSForest
		}
		mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, _ string) (int, any, error) {
			out, err := do(ctx)
			return status, out, apiError(err)
		})
	}
	changeJSON := func(status int, do func(ctx context.Context) (any, error)) {
		api.RequireMutationBody(r)
		change(status, do)
	}
	read := func(out any, err error) {
		if err != nil {
			a.WriteError(w, apiError(err))
			return
		}
		a.WriteJSON(w, http.StatusOK, out)
	}
	program := func(ctx context.Context, id string) (any, error) { return s.Program(ctx, a, tenantID, id) }
	switch op {
	case "listADCSForests":
		forests, err := s.Forests(ctx, tenantID)
		out := []ForestView{}
		for _, f := range forests {
			var view ForestView
			if err == nil {
				view, err = s.view(ctx, tenantID, f, readAgents, false)
			}
			out = append(out, view)
		}
		read(Page[ForestView]{Items: out}, err)
	case "getADCSForest":
		f, err := s.Forest(ctx, tenantID, id)
		read(forest(ctx, f, err))
	case "addADCSForest":
		changeJSON(http.StatusCreated, func(ctx context.Context) (any, error) {
			var req ForestRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			f, err := s.AddForest(ctx, tenantID, commandID(tenantID, r), req)
			return forest(ctx, f, err)
		})
	case "removeADCSForest":
		change(http.StatusOK, func(ctx context.Context) (any, error) {
			f, err := s.RemoveForest(ctx, tenantID, id)
			return forest(ctx, f, err)
		})
	case "setADCSForestSchedule":
		changeJSON(http.StatusOK, func(ctx context.Context) (any, error) {
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if req.Enabled == nil {
				return nil, invalid("Set enabled to true or false to choose whether this forest is read on a schedule.")
			}
			f, err := s.SetSchedule(ctx, tenantID, id, commandID(tenantID, r), *req.Enabled)
			return forest(ctx, f, err)
		})
	case "readADCSForest":
		change(http.StatusAccepted, func(ctx context.Context) (any, error) {
			f, err := s.Read(ctx, tenantID, id, commandID(tenantID, r))
			return forest(ctx, f, err)
		})
	case "listADCSForestCertificates":
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > 500 {
				a.WriteError(w, apiError(invalid("limit must be 1-500.")))
				return
			}
			limit = n
		}
		read(s.Certificates(ctx, a, tenantID, id, limit, r.URL.Query().Get("cursor")))
	case "getADCSForestDependencies":
		out, err := s.Dependencies(ctx, a, tenantID, id, a.Permits(r, tenantID, authz.OwnersRead))
		// Accounts are people; a reader of certificates sees them.
		if !a.Permits(r, tenantID, authz.CertsRead) {
			for i := range out.Authorities {
				out.Authorities[i].Accounts, out.Authorities[i].Hosts = []Count{}, []string{}
			}
		}
		read(out, err)
	case "listADCSPrograms":
		programs, err := s.Programs(ctx, tenantID)
		out := []ProgramSummary{}
		for _, p := range programs {
			out = append(out, ProgramSummary{ID: p.ID, Name: p.Name, CreatedBy: p.CreatedBy, CreatedAt: p.CreatedAt, Groups: len(p.Plan.Groups)})
		}
		read(Page[ProgramSummary]{Items: out}, err)
	case "getADCSProgram":
		read(program(ctx, id))
	case "saveADCSProgram":
		changeJSON(http.StatusCreated, func(ctx context.Context) (any, error) {
			var req ProgramRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			command := commandID(tenantID, r)
			saved, err := s.SaveProgram(ctx, tenantID, command, command, req, func(ctx context.Context, subject string) (func(authz.Permission) bool, error) {
				return a.SubjectRights(ctx, tenantID, subject)
			})
			if err != nil {
				return nil, err
			}
			return program(ctx, saved)
		})
	case "removeADCSProgram":
		change(http.StatusOK, func(ctx context.Context) (any, error) {
			view, err := program(ctx, id)
			if err != nil {
				return nil, err
			}
			return view, s.RemoveProgram(ctx, tenantID, id)
		})
	case "previewADCSProgram":
		read(s.Preview(a, r, tenantID, id))
	case "decideADCSGroup":
		if !a.Permits(r, tenantID, authz.CertsIssue) {
			a.WriteError(w, apiError(forbid("Deciding a group needs the right to issue certificates.")))
			return
		}
		changeJSON(http.StatusOK, func(ctx context.Context) (any, error) {
			var req DecisionRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if err := s.Decide(ctx, a, tenantID, id, group, subject, commandID(tenantID, r), req); err != nil {
				return nil, err
			}
			return program(ctx, id)
		})
	case "startADCSWave":
		wave, err := strconv.Atoi(r.PathValue("wave"))
		if err != nil {
			a.WriteError(w, apiError(ErrNotFound))
			return
		}
		change(http.StatusOK, func(ctx context.Context) (any, error) {
			return s.StartWave(a, r.WithContext(ctx), tenantID, id, subject, wave)
		})
	case "continueADCSGroup":
		change(http.StatusOK, func(ctx context.Context) (any, error) {
			if err := s.Continue(ctx, a, tenantID, id, group); err != nil {
				return nil, err
			}
			return program(ctx, id)
		})
	case "rollbackADCSGroup":
		changeJSON(http.StatusOK, func(ctx context.Context) (any, error) {
			var req RollbackRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if err := s.Rollback(ctx, a, tenantID, id, group, commandID(tenantID, r), req); err != nil {
				return nil, err
			}
			return program(ctx, id)
		})
	case "getADCSRetirement":
		read(s.Retirement(ctx, a, tenantID, id))
	case "acceptADCSException":
		if !a.Permits(r, tenantID, authz.CertsIssue) {
			a.WriteError(w, apiError(forbid("Accepting what stays behind needs the right to issue certificates.")))
			return
		}
		changeJSON(http.StatusOK, func(ctx context.Context) (any, error) {
			var req ExceptionRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if err := s.Accept(ctx, a, tenantID, id, subject, commandID(tenantID, r), req); err != nil {
				return nil, err
			}
			return s.Retirement(ctx, a, tenantID, id)
		})
	case "retireADCSAuthority":
		changeJSON(http.StatusOK, func(ctx context.Context) (any, error) {
			var req RetireRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if err := s.Retire(ctx, a, tenantID, id, req); err != nil {
				return nil, err
			}
			return s.Retirement(ctx, a, tenantID, id)
		})
	case "getADCSProgramEvidence":
		read(s.Evidence(ctx, a, tenantID, id, subject))
	default:
		a.WriteError(w, api.ErrStatus(http.StatusNotFound, "no such route"))
	}
}

// ProgramSummary is one row of the list of programs.
type ProgramSummary struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Groups    int       `json:"groups"`
}
