// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/agentid/receiver"
	"trstctl.com/trstctl/internal/api"
)

// callCheckMaxBody bounds a check request: a credential is a few kilobytes.
const callCheckMaxBody = 64 << 10

// CallCheckRequest is one delegated call that a service received.
type CallCheckRequest struct {
	// Credential is the presented X.509 credential (DER), and CredentialID the
	// ID that the caller presents beside it.
	Credential   []byte `json:"credential"`
	CredentialID string `json:"credential_id"`
	// Scope and Tool are what the call wants to do, Audience the name the
	// service is known by, Caller the agent ID its connection proved.
	Scope    string `json:"scope,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Audience string `json:"audience,omitempty"`
	Caller   string `json:"caller,omitempty"`
}

// CheckCall decides a received call from the tenant's own issuing CA, root
// anchors, delegation chain and credential status.
func (s *service) CheckCall(ctx context.Context, tenantID string, req CallCheckRequest) (receiver.Answer, error) {
	if s.repo == nil {
		return receiver.Answer{}, ErrIssuingCAUnavailable
	}
	ca, err := s.IssuingCA(ctx, tenantID)
	if err != nil {
		return receiver.Answer{}, err
	}
	anchors, err := s.repo.ListRootAnchors(ctx, tenantID)
	if err != nil {
		return receiver.Answer{}, err
	}
	chain, err := s.FetchChain(ctx, tenantID, req.CredentialID)
	if err != nil {
		return receiver.Answer{}, err
	}
	status, err := s.CredentialStatus(ctx, tenantID, req.CredentialID)
	if err != nil {
		return receiver.Answer{}, err
	}
	in := receiver.Input{
		TenantID: tenantID, Credential: req.Credential, IssuingCA: ca.CertificateDER, Chain: chain.Records,
		Status: status.Status, StatusSHA256: status.CredentialSHA256,
		Scope: req.Scope, Tool: req.Tool, Audience: req.Audience, Caller: req.Caller, Now: time.Now(),
	}
	for _, a := range anchors {
		in.Roots = append(in.Roots, a.PublicDER)
	}
	return receiver.Check(in), nil
}

// verifyHandler answers a check. It changes nothing, so it takes no
// Idempotency-Key; the API's limit on each tenant's requests bounds its rate.
func verifyHandler(a *api.API, svc Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tenantID, ok := a.Tenant(r)
		if !ok {
			writeProblem(w, http.StatusUnauthorized, "missing or invalid tenant")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, callCheckMaxBody)
		var req CallCheckRequest
		if err := api.DecodeJSONStrict(r, &req); err != nil {
			writeProblem(w, http.StatusBadRequest, "the request must be JSON of at most 64 KiB with known fields")
			return
		}
		if len(req.Credential) == 0 || req.CredentialID == "" {
			writeProblem(w, http.StatusBadRequest, "credential and credential_id are required")
			return
		}
		start := time.Now()
		answer, err := svc.CheckCall(r.Context(), tenantID, req)
		a.ObserveFeature("agentid", "check-call", start, err)
		if err != nil {
			detail := "the call could not be checked; do not honor it until a check answers"
			if errors.Is(err, ErrIssuingCAUnavailable) {
				detail = "the agent issuing CA is unavailable; do not honor the call until a check answers"
			}
			writeProblem(w, http.StatusServiceUnavailable, detail)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, answer)
	}
}

func callCheckSchemas() map[string]*api.Schema {
	text := func(description string) *api.Schema { return &api.Schema{Type: "string", Description: description} }
	list := func() *api.Schema { return &api.Schema{Type: "array", Items: api.StringSchema()} }
	return map[string]*api.Schema{
		"AGIDCallCheckRequest": api.ObjectSchema(map[string]*api.Schema{
			"credential":    text("the presented X.509 credential, base64 DER"),
			"credential_id": text("the credential ID the caller presented beside it"),
			"scope":         text("the scope the call needs"),
			"tool":          text("the tool the call uses"),
			"audience":      text("the name this service is known by"),
			"caller":        text("the agent ID that the connection proved"),
		}, "credential", "credential_id"),
		"AGIDCallCheck": api.ObjectSchema(map[string]*api.Schema{
			"allowed":         api.BooleanSchema(),
			"reason":          text("why the call may or may not be honored"),
			"behind_the_call": list(), "agent": api.StringSchema(), "scopes": list(), "tools": list(), "audiences": list(),
			"ends_at": api.TimestampSchema(),
		}, "allowed", "reason"),
	}
}
