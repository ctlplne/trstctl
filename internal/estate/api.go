// SPDX-License-Identifier: BUSL-1.1

package estate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/inputtext"
)

var idSpace = uuid.MustParse("b0a3f3c2-6a51-4b0e-9d2e-6f1f8a4f7c11")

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
		return api.ErrStatus(http.StatusNotFound, "There is no such installation or agreement.")
	}
	return err
}

// ServeEstate implements api.EstateService. The route has already checked the
// caller's permission; what a reader may see is read again here, every time.
func (s *Service) ServeEstate(a *api.API, op string, w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.Tenant(r)
	if !ok {
		a.WriteProblemUnauthorized(w)
		return
	}
	id := r.PathValue("id")
	if id != "" {
		parsed, err := uuid.Parse(id)
		if err != nil {
			a.WriteError(w, apiError(ErrNotFound))
			return
		}
		id = parsed.String()
	}
	change := func(status int, do func(ctx context.Context, tenantID string) (any, error)) {
		a.Mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
			out, err := do(ctx, tenantID)
			return status, out, apiError(err)
		})
	}
	changeJSON := func(status int, do func(ctx context.Context, tenantID string) (any, error)) {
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
	ctx := r.Context()
	subject, err := api.AuthenticatedPrincipalSubject(ctx)
	if err != nil {
		a.WriteProblemUnauthorized(w)
		return
	}
	viewer := func() (Viewer, error) {
		v := Viewer{All: a.Permits(r, tenantID, authz.EstateManage), Owners: a.Permits(r, tenantID, authz.OwnersRead)}
		if v.All {
			return v, nil
		}
		units, err := s.UnitsOf(ctx, tenantID, subject)
		v.Units = units
		return v, err
	}
	limit := func() (int, error) {
		raw := r.URL.Query().Get("limit")
		if raw == "" {
			return 50, nil
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return 0, refuse("limit must be 1-200.")
		}
		return n, nil
	}
	view := func(i Installation, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		out := s.view(i)
		uploads, err := s.Uploads(ctx, tenantID)
		if u, ok := uploads[i.ID]; ok {
			out.Import = &u
		}
		return out, err
	}
	rights := func(ctx context.Context, subject string) (func(authz.Permission) bool, error) {
		return a.SubjectRights(ctx, tenantID, subject)
	}
	holds := func(part string) bool {
		for _, perm := range partRights(part) {
			if !a.Permits(r, tenantID, perm) {
				return false
			}
		}
		return true
	}
	query := r.URL.Query()
	switch op {
	case "listEstateShares":
		out, err := s.Shares(ctx, tenantID)
		for i := range out {
			if err == nil {
				err = s.Standing(ctx, &out[i], rights)
			}
		}
		read(Page[Share]{Items: out}, err)
	case "listEstateShareFetches":
		out, err := s.Fetches(ctx, tenantID, id, 200)
		read(Page[Fetch]{Items: out}, err)
	case "createEstateShare":
		changeJSON(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			var req ShareRequest
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			return s.Allow(ctx, tenantID, commandID(tenantID, r), req, holds)
		})
	case "confirmEstateShare":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return s.Confirm(ctx, tenantID, id, holds) })
	case "endEstateShare":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return s.End(ctx, tenantID, id) })
	case "exportEstateShare":
		out, err := s.ExportShare(ctx, tenantID, id, Caller{Subject: subject, Manages: a.Permits(r, tenantID, authz.EstateManage)}, rights, a.CBOMPages)
		read(out, err)
	case "listEstateInstallations":
		v, err := viewer()
		if err != nil {
			a.WriteError(w, err)
			return
		}
		seen, err := s.Seen(ctx, tenantID, v)
		var uploads map[string]Upload
		if err == nil {
			uploads, err = s.Uploads(ctx, tenantID)
		}
		out := []InstallationView{}
		for _, i := range seen {
			one := s.view(i)
			if u, ok := uploads[i.ID]; ok {
				one.Import = &u
			}
			if !v.All {
				one.URL = ""
			}
			out = append(out, one)
		}
		read(Page[InstallationView]{Items: out}, err)
	case "previewEstateCard":
		var req struct {
			Card Card `json:"card"`
		}
		if err := api.DecodeJSONStrict(r, &req); err != nil {
			a.WriteError(w, err)
			return
		}
		read(s.Preview(ctx, tenantID, req.Card))
	case "registerEstateInstallation":
		changeJSON(http.StatusCreated, func(ctx context.Context, tenantID string) (any, error) {
			var req RegisterRequest
			defer func() { secret.Wipe(req.Token) }()
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			mayEgress := a.Permits(r, tenantID, authz.PrivateEgress)
			return view(s.Register(ctx, tenantID, commandID(tenantID, r), req, mayEgress))
		})
	case "removeEstateInstallation":
		change(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) { return view(s.Remove(ctx, tenantID, id)) })
	case "importEstateBundle":
		a.MutateWithBodyLimit(w, r, r.Header.Get("Idempotency-Key"), maxBundleBytes+(1<<20), func(ctx context.Context, tenantID string) (int, any, error) {
			var bundle Bundle
			raw, err := io.ReadAll(io.LimitReader(r.Body, maxBundleBytes+(1<<20)))
			if err == nil {
				err = inputtext.OneSpelling(raw)
			}
			decoder := json.NewDecoder(bytes.NewReader(raw))
			decoder.DisallowUnknownFields()
			if err != nil || decoder.Decode(&bundle) != nil {
				return 0, nil, api.ErrStatus(http.StatusBadRequest, "This is not an estate export. Choose the file that the installation saved, at most 64 MiB.")
			}
			out, err := s.Receive(ctx, tenantID, id, bundle, MethodFile)
			return http.StatusAccepted, out, apiError(err)
		})
	case "collectEstateInstallation":
		change(http.StatusAccepted, func(ctx context.Context, tenantID string) (any, error) {
			return view(s.requestCollection(ctx, tenantID, id))
		})
	case "setEstateInstallationSchedule":
		changeJSON(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			var req struct {
				Enabled *bool `json:"enabled"`
			}
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			if req.Enabled == nil {
				return nil, api.ErrStatus(http.StatusBadRequest, "Set enabled to true to start scheduled collection or false to stop it.")
			}
			return view(s.SetSchedule(ctx, tenantID, id, *req.Enabled))
		})
	case "setEstateViewer":
		changeJSON(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
			var req ViewerGrant
			if err := api.DecodeJSONStrict(r, &req); err != nil {
				return nil, err
			}
			return s.SetViewer(ctx, tenantID, req)
		})
	case "listEstateViewers":
		out, err := s.Viewers(ctx, tenantID)
		read(Page[ViewerGrant]{Items: out}, err)
	default:
		v, err := viewer()
		if err != nil {
			a.WriteError(w, err)
			return
		}
		switch op {
		case "getEstatePicture":
			read(s.Picture(ctx, tenantID, v, query.Get("view"), query.Get("risk") == "true"))
		case "listEstateItems":
			n, err := limit()
			if err != nil {
				a.WriteError(w, apiError(err))
				return
			}
			filter := ItemFilter{View: strings.TrimSpace(query.Get("view")), Value: query.Get("value"), Risk: query.Get("risk") == "true",
				Limit: n, Cursor: query.Get("cursor")}
			if filter.Value == "" {
				filter.View = ""
			}
			read(s.Items(ctx, tenantID, v, filter))
		case "listEstateConflicts":
			n, err := limit()
			if err != nil {
				a.WriteError(w, apiError(err))
				return
			}
			read(s.Conflicts(ctx, tenantID, v, n, query.Get("cursor")))
		case "decideEstateConflict":
			changeJSON(http.StatusOK, func(ctx context.Context, tenantID string) (any, error) {
				var req struct {
					Identity  string `json:"identity"`
					Attribute string `json:"attribute"`
					Value     string `json:"value"`
					Reason    string `json:"reason"`
				}
				if err := api.DecodeJSONStrict(r, &req); err != nil {
					return nil, err
				}
				return s.Decide(ctx, tenantID, v, req.Identity, req.Attribute, req.Value, req.Reason)
			})
		case "getEstateProgress":
			points, err := s.Progress(ctx, tenantID, v)
			read(map[string]any{"points": points}, err)
		case "exportEstate":
			read(s.Export(ctx, tenantID, v, query.Get("format")))
		case "getEstateEvidence":
			read(s.Evidence(ctx, tenantID, v, subject))
		default:
			a.WriteError(w, api.ErrStatus(http.StatusNotFound, "no such route"))
		}
	}
}
