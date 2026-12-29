// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/policy"
)

// Trying a lifecycle rule on past requests: the rule decides again on the input of each
// recorded decision, and the answer names those it would have decided otherwise. Nothing is
// stored and no decision is recorded.

const (
	policyTryDefaultDays = 30
	policyTryMaxDays     = 366
	// A rule runs once per request, so one call stops here and says so.
	policyTryMaxRequests = 2000
	policyTryMaxListed   = 200
)

type policyTryRequest struct {
	Module string `json:"module"`
	Days   int    `json:"days,omitempty"`
}

type policyTryItem struct {
	At         time.Time `json:"at"`
	Action     string    `json:"action"`
	Actor      string    `json:"actor,omitempty"`
	Subject    string    `json:"subject,omitempty"`
	Names      []string  `json:"names"`
	WasAllowed bool      `json:"was_allowed"`
	WouldAllow bool      `json:"would_allow"`
	Reason     string    `json:"reason,omitempty"`
	// Missing names the facts that were not recorded for this request. The rule read the
	// input without them.
	Missing []string `json:"missing"`
}

type policyTryResponse struct {
	ModuleSHA256 string    `json:"module_sha256"`
	From         time.Time `json:"from"`
	Through      time.Time `json:"through"`
	Evaluated    int       `json:"evaluated"`
	NowRefused   int       `json:"now_refused"`
	NowAllowed   int       `json:"now_allowed"`
	Incomplete   int       `json:"incomplete"`
	// NotEvaluated counts decisions recorded without their input, which no rule can read again.
	NotEvaluated int             `json:"not_evaluated"`
	Truncated    bool            `json:"truncated"`
	Changed      []policyTryItem `json:"changed"`
	// DetailsWithheld says that names, people and reasons were left out, because the
	// caller may not read the audit record.
	DetailsWithheld bool `json:"details_withheld"`
}

type pastRequest struct {
	at      time.Time
	record  policy.DecisionRecord
	missing []string
}

func (a *API) tryPolicyOnPastRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req policyTryRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	out, err := a.tryPolicy(r, tenantID, req)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

// tryPolicy lets a candidate rule decide again on the requests of the period.
func (a *API) tryPolicy(r *http.Request, tenantID string, req policyTryRequest) (policyTryResponse, error) {
	var none policyTryResponse
	if req.Days == 0 {
		req.Days = policyTryDefaultDays
	}
	if req.Days < 1 || req.Days > policyTryMaxDays {
		return none, errStatus(http.StatusBadRequest, "days must be between 1 and 366")
	}
	module := strings.TrimSpace(req.Module)
	if module == "" || len(module) > policyVersionMaxModuleBytes {
		return none, errStatus(http.StatusBadRequest, "module is required and must be within the size limit")
	}
	live, ok := a.liveLifecyclePolicy()
	if !ok || a.log == nil || a.store == nil {
		return none, errStatus(http.StatusServiceUnavailable, "live lifecycle policy activation is not configured")
	}
	engine, info, _, err := live.PrepareModuleContext(r.Context(), module)
	if err == nil {
		err = policy.CheckLifecyclePackage(module)
	}
	if err != nil {
		return none, policyVersionCompileError(err)
	}
	now := time.Now().UTC()
	out := policyTryResponse{ModuleSHA256: info.ModuleSHA256, From: now.AddDate(0, 0, -req.Days), Through: now, Changed: []policyTryItem{}}
	// The rule under trial reads the recorded input of past requests and can give any of it
	// as its reason, so showing that is reading the audit record.
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	out.DetailsWithheld = !principal.Can(authz.AuditRead, scope) || a.checkABAC(r.Context(), r, principal, authz.AuditRead, scope) != nil
	past, err := a.pastPolicyRequests(r.Context(), live, tenantID, &out)
	if err != nil {
		return none, err
	}
	for _, request := range past {
		record := request.record
		decision, err := engine.Preview(r.Context(), policy.Input{Action: record.Action, TenantID: tenantID, Profile: record.Profile,
			Subject: record.Subject, Actor: record.Actor, Request: record.Request})
		if err != nil {
			return none, errStatus(http.StatusServiceUnavailable, "the rule could not be evaluated on a past request; try again")
		}
		out.Evaluated++
		if len(request.missing) > 0 {
			out.Incomplete++
		}
		if decision.Allow == record.Allow {
			continue
		}
		if record.Allow {
			out.NowRefused++
		} else {
			out.NowAllowed++
		}
		if len(out.Changed) >= policyTryMaxListed {
			out.Truncated = true
			continue
		}
		names := []string{}
		if record.Request != nil {
			names = append(names, record.Request.DNSNames...)
			if len(names) == 0 && record.Request.CommonName != "" {
				names = append(names, record.Request.CommonName)
			}
		}
		item := policyTryItem{At: request.at, Action: string(record.Action), Names: []string{},
			WasAllowed: record.Allow, WouldAllow: decision.Allow, Missing: request.missing}
		if !out.DetailsWithheld {
			item.Actor, item.Subject, item.Names, item.Reason = record.Actor, record.Subject, names, decision.Reason
		}
		out.Changed = append(out.Changed, item)
	}
	return out, nil
}

// pastPolicyRequests collects the requests of the period, newest first. A decision recorded
// with its input is read as it was; one request that was asked several times counts once.
// Certificates issued before inputs were recorded are described from their own records.
func (a *API) pastPolicyRequests(ctx context.Context, live liveLifecyclePolicy, tenantID string, out *policyTryResponse) ([]pastRequest, error) {
	through, err := a.log.LastSequence(ctx)
	if err != nil {
		return nil, err
	}
	latest := map[string]pastRequest{}
	recordedSince := out.Through
	from, err := a.log.SequenceSince(ctx, out.From.Add(-time.Hour))
	if err != nil {
		return nil, err
	}
	if from <= through {
		err = a.log.ReplayTenantTypesThrough(ctx, tenantID, from, through, []string{"policy.decision"}, func(e events.Event) error {
			var record policy.DecisionRecord
			if e.Time.Before(out.From) || json.Unmarshal(e.Data, &record) != nil {
				return nil
			}
			switch record.Action {
			case policy.ActionIssue, policy.ActionDeploy, policy.ActionRevoke:
			default:
				return nil
			}
			if record.Request == nil {
				out.NotEvaluated++
				return nil
			}
			if e.Time.Before(recordedSince) {
				recordedSince = e.Time
			}
			asked, err := json.Marshal(record.Request)
			if err != nil {
				return err
			}
			latest[string(record.Action)+"\x00"+record.Subject+"\x00"+record.Profile+"\x00"+string(asked)] =
				pastRequest{at: e.Time, record: record, missing: missingFacts(record)}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	past := make([]pastRequest, 0, len(latest))
	for _, request := range latest {
		past = append(past, request)
	}
	issued, err := a.store.ListCertificatesRecordedBetween(ctx, tenantID, out.From, recordedSince, policyTryMaxRequests)
	if err != nil {
		return nil, err
	}
	for _, certificate := range issued {
		in, err := live.Complete(ctx, policy.Input{Action: policy.ActionIssue, TenantID: tenantID, Subject: certificate.ID})
		if err != nil {
			return nil, err
		}
		record := policy.DecisionRecord{Action: in.Action, Subject: in.Subject, Allow: true, Request: in.Request}
		past = append(past, pastRequest{at: certificate.At, record: record, missing: missingFacts(record)})
	}
	slices.SortStableFunc(past, func(x, y pastRequest) int { return y.at.Compare(x.at) })
	if len(past) > policyTryMaxRequests {
		past, out.Truncated = past[:policyTryMaxRequests], true
	}
	return past, nil
}

// missingFacts names what the input of a past request does not say.
func missingFacts(record policy.DecisionRecord) []string {
	request := record.Request
	if request == nil {
		request = &policy.RequestFacts{}
	}
	missing := []string{}
	for _, fact := range []struct {
		name    string
		present bool
	}{
		{"actor", record.Actor != ""},
		{"names", request.CommonName != "" || len(request.DNSNames)+len(request.IPAddresses)+len(request.URIs)+len(request.EmailAddresses) > 0},
		{"lifetime_hours", request.LifetimeHours > 0},
		{"key", request.Key != nil},
		{"issuer", request.Issuer != nil},
		{"source", request.Source != ""},
		{"requester_roles", len(request.Requester) > 0},
	} {
		if !fact.present {
			missing = append(missing, fact.name)
		}
	}
	return missing
}
