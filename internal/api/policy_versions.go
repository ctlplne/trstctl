// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	guuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/policy"
)

const (
	policyVersionAuthoredEventType   = "policy.version.authored"
	policyVersionActivatedEventType  = "policy.version.activated"
	policyVersionRolledBackEventType = "policy.version.rolled_back"
	policyVersionBootID              = "boot-lifecycle"
	policyVersionMaxModuleBytes      = 64 << 10
	policyVersionMaxPerTenant        = 32
	policyVersionMemoMaxTenants      = 16
)

var errPolicyVersionStateChanged = errors.New("policy version state changed during preparation")

type policyVersionCreateRequest struct {
	ID           string   `json:"id,omitempty"`
	Kind         string   `json:"kind,omitempty"`
	Module       string   `json:"module"`
	Description  string   `json:"description,omitempty"`
	ChangeRef    string   `json:"change_ref,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

type policyVersionActionRequest struct {
	Reason       string   `json:"reason"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

type policyVersionAuthoredEvent struct {
	ID           string   `json:"id"`
	Kind         string   `json:"kind"`
	Module       string   `json:"module"`
	ModuleSHA256 string   `json:"module_sha256"`
	Package      string   `json:"package"`
	Query        string   `json:"query"`
	Description  string   `json:"description,omitempty"`
	ChangeRef    string   `json:"change_ref,omitempty"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	Author       string   `json:"author,omitempty"`
}

type policyVersionActivatedEvent struct {
	ID                   string   `json:"id"`
	Kind                 string   `json:"kind"`
	Reason               string   `json:"reason"`
	EvidenceRefs         []string `json:"evidence_refs,omitempty"`
	ActivatedBy          string   `json:"activated_by,omitempty"`
	PreviousID           string   `json:"previous_id,omitempty"`
	PreviousModule       string   `json:"previous_module,omitempty"`
	PreviousModuleSHA256 string   `json:"previous_module_sha256,omitempty"`
	PreviousPackage      string   `json:"previous_package,omitempty"`
	PreviousQuery        string   `json:"previous_query,omitempty"`
}

type policyVersionRolledBackEvent struct {
	ID                     string   `json:"id"`
	Kind                   string   `json:"kind"`
	Reason                 string   `json:"reason"`
	EvidenceRefs           []string `json:"evidence_refs,omitempty"`
	RolledBackBy           string   `json:"rolled_back_by,omitempty"`
	RollbackToID           string   `json:"rollback_to_id"`
	RollbackToModule       string   `json:"rollback_to_module"`
	RollbackToModuleSHA256 string   `json:"rollback_to_module_sha256"`
	RollbackToPackage      string   `json:"rollback_to_package"`
	RollbackToQuery        string   `json:"rollback_to_query"`
}

type policyVersionResponse struct {
	ID                string     `json:"id"`
	TenantID          string     `json:"tenant_id"`
	Kind              string     `json:"kind"`
	Module            string     `json:"module,omitempty"`
	ModuleSHA256      string     `json:"module_sha256"`
	Package           string     `json:"package"`
	Query             string     `json:"query"`
	Description       string     `json:"description,omitempty"`
	ChangeRef         string     `json:"change_ref,omitempty"`
	EvidenceRefs      []string   `json:"evidence_refs"`
	Status            string     `json:"status"`
	Active            bool       `json:"active"`
	RollbackAvailable bool       `json:"rollback_available"`
	CreatedBy         string     `json:"created_by,omitempty"`
	ActivatedBy       string     `json:"activated_by,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
	ActivatedAt       *time.Time `json:"activated_at,omitempty"`
	UpdatedAt         *time.Time `json:"updated_at,omitempty"`
	RolledBackAt      *time.Time `json:"rolled_back_at,omitempty"`
	RollbackFromID    string     `json:"rollback_from_id,omitempty"`
	RollbackToID      string     `json:"rollback_to_id,omitempty"`
	AuditEvent        string     `json:"audit_event,omitempty"`
	IdempotencyKey    string     `json:"idempotency_key,omitempty"`

	previousID     string
	previousModule string
	previousInfo   policy.ModuleInfo
	// moduleEventID names the event whose payload holds this version's
	// module text: its authored event, or the rollback that created it.
	// moduleWithheld says the text is not kept in memory (C0097) and is read
	// back from that event when it is needed.
	moduleEventID  string
	moduleWithheld bool
}

type policyVersionListResponse struct {
	Items       []policyVersionResponse  `json:"items"`
	Active      *policyVersionResponse   `json:"active,omitempty"`
	Counts      policyVersionListSummary `json:"counts"`
	Enforcement policyEnforcementStatus  `json:"enforcement"`
}

type policyEnforcementStatus struct {
	Enabled      bool   `json:"enabled"`
	ModuleSHA256 string `json:"module_sha256,omitempty"`
}

type policyVersionListSummary struct {
	Total      int `json:"total"`
	Active     int `json:"active"`
	Draft      int `json:"draft"`
	Inactive   int `json:"inactive"`
	RolledBack int `json:"rolled_back"`
}

type policyVersionState struct {
	items        map[string]*policyVersionResponse
	order        []string
	activeByKind map[string]string
}

type liveLifecyclePolicy interface {
	PrepareModule(module string) (*policy.Engine, policy.ModuleInfo, string, error)
	PrepareModuleContext(context.Context, string) (*policy.Engine, policy.ModuleInfo, string, error)
	SetModuleResolver(policy.ModuleResolver)
	BootModule() (string, policy.ModuleInfo)
	ActiveModule(context.Context, string) (string, policy.ModuleInfo, error)
	Complete(context.Context, policy.Input) (policy.Input, error)
}

//trstctl:mutation
func (a *API) createPolicyVersion(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	var (
		req    policyVersionCreateRequest
		kind   policy.DryRunKind
		id     string
		refs   []string
		info   policy.ModuleInfo
		module string
	)
	a.mutatePolicyVersion(w, r, idempotencyKey, func(ctx context.Context, _ string) error {
		live, ok := a.liveLifecyclePolicy()
		if !ok {
			return errStatus(http.StatusServiceUnavailable, "live lifecycle policy activation is not configured")
		}
		if err := decodeJSON(r, &req); err != nil {
			return errWithStatus(http.StatusBadRequest, err)
		}
		var err error
		kind, err = normalizePolicyVersionKind(req.Kind)
		if err != nil {
			return err
		}
		id, err = normalizePolicyVersionID(req.ID)
		if err != nil {
			return err
		}
		req.Module = strings.TrimSpace(req.Module)
		if req.Module == "" {
			return errStatus(http.StatusBadRequest, "module is required")
		}
		if len(req.Module) > policyVersionMaxModuleBytes {
			return errStatus(http.StatusRequestEntityTooLarge, "policy module exceeds the size limit")
		}
		refs, err = normalizePolicyEvidenceRefs(req.EvidenceRefs)
		if err != nil {
			return err
		}
		compileCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, info, module, err = live.PrepareModuleContext(compileCtx, req.Module)
		if err == nil {
			err = policy.CheckLifecyclePackage(module)
		}
		return policyVersionCompileError(err)
	}, func(ctx context.Context, tenantID string) (int, any, error) {
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		if _, exists := state.items[id]; exists {
			return 0, nil, errStatus(http.StatusConflict, "policy version already exists")
		}
		if err := checkPolicyVersionBudget(state, req.Module); err != nil {
			return 0, nil, err
		}
		for _, rec := range state.items {
			if rec.Kind == string(kind) && rec.ModuleSHA256 == info.ModuleSHA256 {
				return 0, nil, errStatus(http.StatusConflict, "policy module already has a version")
			}
		}
		author := ""
		if actor, ok := events.ActorFromContext(ctx); ok {
			author = actor.Subject
		}
		payload, err := json.Marshal(policyVersionAuthoredEvent{
			ID: id, Kind: string(kind), Module: module, ModuleSHA256: info.ModuleSHA256,
			Package: info.Package, Query: info.Query, Description: trimPolicyText(req.Description, 500),
			ChangeRef: trimPolicyText(req.ChangeRef, 260), EvidenceRefs: refs, Author: author,
		})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.appendPolicyVersionEvent(ctx, tenantID, policyVersionAuthoredEventType, payload)
		if err != nil {
			return 0, nil, err
		}
		resp := policyVersionResponse{
			ID: id, TenantID: tenantID, Kind: string(kind), Module: module,
			ModuleSHA256: info.ModuleSHA256, Package: info.Package, Query: info.Query,
			Description: trimPolicyText(req.Description, 500), ChangeRef: trimPolicyText(req.ChangeRef, 260),
			EvidenceRefs: refs, Status: "draft", CreatedBy: author, CreatedAt: &ev.Time,
			UpdatedAt: &ev.Time, AuditEvent: policyVersionAuthoredEventType, IdempotencyKey: idempotencyKey,
		}
		return http.StatusCreated, resp, nil
	})
}

func (a *API) listPolicyVersions(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	state, err := a.policyVersions(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]policyVersionResponse, 0, len(state.order))
	for _, id := range state.order {
		if rec := state.items[id]; rec != nil {
			items = append(items, policyVersionListItem(*rec))
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		return policyVersionSortTime(items[i]).Before(policyVersionSortTime(items[j]))
	})
	summary := policyVersionListSummary{Total: len(items)}
	var active *policyVersionResponse
	for i := range items {
		switch items[i].Status {
		case "active":
			summary.Active++
		case "draft":
			summary.Draft++
		case "inactive":
			summary.Inactive++
		case "rolled_back":
			summary.RolledBack++
		}
		if items[i].Active {
			copy := items[i]
			active = &copy
		}
	}
	posture := policyEnforcementStatus{}
	if live, configured := a.liveLifecyclePolicy(); configured {
		_, info, err := live.ActiveModule(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, errStatus(http.StatusServiceUnavailable, "active tenant policy could not be verified"))
			return
		}
		_, bootInfo := live.BootModule()
		expectedHash := bootInfo.ModuleSHA256
		if active != nil {
			expectedHash = active.ModuleSHA256
		}
		if info.ModuleSHA256 != expectedHash {
			a.writeError(w, errStatus(http.StatusServiceUnavailable, "active tenant policy changed during this read; refresh its state"))
			return
		}
		posture = policyEnforcementStatus{Enabled: true, ModuleSHA256: info.ModuleSHA256}
	}
	a.writeJSON(w, http.StatusOK, policyVersionListResponse{Items: items, Active: active, Counts: summary, Enforcement: posture})
}

// getPolicyVersion reads one version whole: an approver agrees to a text, not to
// a digest of it.
func (a *API) getPolicyVersion(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	state, err := a.policyVersions(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	rec := state.items[strings.TrimSpace(r.PathValue("id"))]
	if rec == nil {
		a.writeError(w, errStatus(http.StatusNotFound, "there is no rule version with this ID"))
		return
	}
	out := *rec
	if out.Module, err = a.policyVersionModuleText(r.Context(), rec); err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) activatePolicyVersion(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := strings.TrimSpace(r.PathValue("id"))
	var (
		req            policyVersionActionRequest
		decoded        bool
		info           policy.ModuleInfo
		module         string
		previousModule string
		previousInfo   policy.ModuleInfo
		previousID     string
	)
	a.mutatePolicyVersion(w, r, idempotencyKey, func(ctx context.Context, tenantID string) error {
		live, ok := a.liveLifecyclePolicy()
		if !ok {
			return errStatus(http.StatusServiceUnavailable, "live lifecycle policy activation is not configured")
		}
		if !decoded {
			var err error
			req, err = decodePolicyVersionActionRequest(r, "activation reason is required")
			if err != nil {
				return err
			}
			decoded = true
		}
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return err
		}
		rec := state.items[id]
		if rec == nil {
			return errStatus(http.StatusNotFound, "policy version not found")
		}
		if rec.Kind != string(policy.DryRunKindLifecycle) {
			return errStatus(http.StatusBadRequest, "only lifecycle policy versions can be activated")
		}
		text, err := a.policyVersionModuleText(ctx, rec)
		if err != nil {
			return err
		}
		compileCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, info, module, err = live.PrepareModuleContext(compileCtx, text)
		if err == nil {
			err = policy.CheckLifecyclePackage(module)
		}
		if err != nil {
			return policyVersionCompileError(err)
		}
		previousModule, previousInfo, err = live.ActiveModule(compileCtx, tenantID)
		if err != nil {
			return err
		}
		previousID = state.activeByKind[rec.Kind]
		expected := ""
		if previousID == "" {
			_, bootInfo := live.BootModule()
			expected = bootInfo.ModuleSHA256
		} else if active := state.items[previousID]; active != nil {
			expected = active.ModuleSHA256
		}
		if previousInfo.ModuleSHA256 != expected {
			return errPolicyVersionStateChanged
		}
		return nil
	}, func(ctx context.Context, tenantID string) (int, any, error) {
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		rec := state.items[id]
		if rec == nil || rec.Kind != string(policy.DryRunKindLifecycle) || rec.ModuleSHA256 != info.ModuleSHA256 || state.activeByKind[string(policy.DryRunKindLifecycle)] != previousID {
			return 0, nil, errPolicyVersionStateChanged
		}
		payloadPreviousID := previousID
		if payloadPreviousID == "" {
			payloadPreviousID = policyVersionBootID
		}
		actor := ""
		if evActor, ok := events.ActorFromContext(ctx); ok {
			actor = evActor.Subject
		}
		decision, err := a.decidePolicyChange(ctx, tenantID, "activate", id, previousID, state, idempotencyKey, req.Reason, info, previousInfo)
		if err != nil {
			return 0, nil, err
		}
		payload, err := json.Marshal(policyVersionActivatedEvent{
			ID: id, Kind: rec.Kind, Reason: req.Reason, EvidenceRefs: req.EvidenceRefs, ActivatedBy: actor,
			PreviousID: payloadPreviousID, PreviousModule: previousModule, PreviousModuleSHA256: previousInfo.ModuleSHA256,
			PreviousPackage: previousInfo.Package, PreviousQuery: previousInfo.Query,
		})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.appendRuleChange(ctx, tenantID, policyVersionActivatedEventType, payload, decision)
		if err != nil {
			return 0, nil, err
		}
		out := policyVersionPublic(*rec)
		out.Module = module
		out.ModuleSHA256 = info.ModuleSHA256
		out.Package = info.Package
		out.Query = info.Query
		out.Status = "active"
		out.Active = true
		out.RollbackAvailable = strings.TrimSpace(previousModule) != ""
		out.ActivatedBy = actor
		out.ActivatedAt = &ev.Time
		out.UpdatedAt = &ev.Time
		out.AuditEvent = policyVersionActivatedEventType
		out.IdempotencyKey = idempotencyKey
		return http.StatusOK, out, nil
	})
}

//trstctl:mutation
func (a *API) rollbackPolicyVersion(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := strings.TrimSpace(r.PathValue("id"))
	var (
		req            policyVersionActionRequest
		decoded        bool
		info           policy.ModuleInfo
		module         string
		previousModule string
	)
	a.mutatePolicyVersion(w, r, idempotencyKey, func(ctx context.Context, tenantID string) error {
		live, ok := a.liveLifecyclePolicy()
		if !ok {
			return errStatus(http.StatusServiceUnavailable, "live lifecycle policy activation is not configured")
		}
		if !decoded {
			var err error
			req, err = decodePolicyVersionActionRequest(r, "rollback reason is required")
			if err != nil {
				return err
			}
			decoded = true
		}
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return err
		}
		rec := state.items[id]
		if rec == nil {
			return errStatus(http.StatusNotFound, "policy version not found")
		}
		if !rec.Active || rec.Status != "active" {
			return errStatus(http.StatusConflict, "only the active policy version can be rolled back")
		}
		if strings.TrimSpace(rec.previousModule) == "" {
			return errStatus(http.StatusConflict, "active policy version has no rollback target")
		}
		previousModule = rec.previousModule
		compileCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_, info, module, err = live.PrepareModuleContext(compileCtx, previousModule)
		if err == nil {
			err = policy.CheckLifecyclePackage(module)
		}
		if err != nil {
			return policyVersionCompileError(err)
		}
		return nil
	}, func(ctx context.Context, tenantID string) (int, any, error) {
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return 0, nil, err
		}
		rec := state.items[id]
		if rec == nil || !rec.Active || rec.Status != "active" || rec.previousModule != previousModule {
			return 0, nil, errPolicyVersionStateChanged
		}
		rollbackToID := policyRollbackTargetID(state, id, rec.Kind, info.ModuleSHA256)
		if rollbackToID == "" {
			if len(state.order) >= policyVersionMaxPerTenant {
				return 0, nil, errStatus(http.StatusConflict, "tenant policy version limit reached")
			}
			rollbackToID = guuid.NewString()
		}
		actor := ""
		if evActor, ok := events.ActorFromContext(ctx); ok {
			actor = evActor.Subject
		}
		decision, err := a.decidePolicyChange(ctx, tenantID, "rollback", id, id, state, idempotencyKey, req.Reason, info, policy.ModuleInfo{ModuleSHA256: rec.ModuleSHA256})
		if err != nil {
			return 0, nil, err
		}
		payload, err := json.Marshal(policyVersionRolledBackEvent{
			ID: id, Kind: rec.Kind, Reason: req.Reason, EvidenceRefs: req.EvidenceRefs, RolledBackBy: actor,
			RollbackToID: rollbackToID, RollbackToModule: module, RollbackToModuleSHA256: info.ModuleSHA256,
			RollbackToPackage: info.Package, RollbackToQuery: info.Query,
		})
		if err != nil {
			return 0, nil, err
		}
		ev, err := a.appendRuleChange(ctx, tenantID, policyVersionRolledBackEventType, payload, decision)
		if err != nil {
			return 0, nil, err
		}
		out := policyVersionPublic(*rec)
		out.Status = "rolled_back"
		out.Active = false
		out.RollbackAvailable = false
		out.RollbackFromID = id
		out.RollbackToID = rollbackToID
		out.RolledBackAt = &ev.Time
		out.UpdatedAt = &ev.Time
		out.AuditEvent = policyVersionRolledBackEventType
		out.IdempotencyKey = idempotencyKey
		return http.StatusOK, out, nil
	})
}

func (a *API) liveLifecyclePolicy() (liveLifecyclePolicy, bool) {
	live, ok := a.gate.Policy.(liveLifecyclePolicy)
	return live, ok
}

func (a *API) appendPolicyVersionEvent(ctx context.Context, tenantID, eventType string, payload []byte) (events.Event, error) {
	if eventType != policyVersionAuthoredEventType {
		return events.Event{}, errStatus(http.StatusForbidden, "this rule change has no decision")
	}
	return a.writePolicyVersionEvent(ctx, tenantID, eventType, payload)
}

func (a *API) writePolicyVersionEvent(ctx context.Context, tenantID, eventType string, payload []byte) (events.Event, error) {
	if err := authz.MayWrite(ctx, tenantID, "the policy"); err != nil {
		return events.Event{}, err
	}
	if a.log == nil {
		return events.Event{}, errStatus(http.StatusServiceUnavailable, "policy version event log is not configured")
	}
	return a.log.Append(ctx, events.Event{Type: eventType, TenantID: tenantID, Data: payload})
}

// policyVersions returns the tenant's policy-version projection.
//
// GET /api/v1/policy/versions rebuilt this by replaying the ENTIRE event log
// from sequence 0 on every request. On a deployment with real history that is an
// O(all events) scan per call whose cost only grows, so the endpoint degrades
// with age rather than with load. The projection is memoized against the log
// head via the shared headMemo (F4/V27b): any appended event invalidates it, so
// a cached answer can never differ from what a fresh replay would produce.
//
// Incremental catch-up (F3): the head is one GLOBAL stream, so any tenant's
// append moved it and forced every tenant back to a full from-zero replay of the
// entire log. The Copy hook deep-copies the projection — cloning each
// *policyVersionResponse record, exactly as policyVersionPublic does before
// handing pointers to callers — so the fold can mutate its private copy in place
// while previously returned snapshots stay immutable; only the events after the
// cached sequence are then folded.
func (a *API) policyVersions(ctx context.Context, tenantID string) (*policyVersionState, error) {
	if a.log == nil {
		return nil, errStatus(http.StatusServiceUnavailable, "policy version event log is not configured")
	}
	var result *policyVersionState
	err := withTenantLifecycleReplay(ctx, a.log, a.store, tenantID,
		func(ctx context.Context, scope tenantLifecycleReplayScope) error {
			stream, generation, err := a.log.ActiveHistoryIdentity(ctx)
			if err != nil {
				return err
			}
			result, err = a.policyVersionMemo.get(ctx, a.log,
				tenantID+"\x00"+scope.registrationID+"\x00"+stream+"\x00"+generation,
				func(ctx context.Context) (*policyVersionState, uint64, error) {
					return a.replayPolicyVersions(ctx, tenantID, scope.first)
				},
				&headMemoHooks[*policyVersionState]{
					Copy: copyPolicyVersionState,
					Replay: func(ctx context.Context, from, through uint64, visit func(events.Event) error) error {
						if from < scope.first {
							from = scope.first
						}
						return a.log.ReplayTenantTailThrough(ctx, tenantID, from, through,
							[]string{policyVersionAuthoredEventType, policyVersionActivatedEventType, policyVersionRolledBackEventType}, visit)
					},
					Fold: func(state **policyVersionState, ev events.Event) error {
						return foldPolicyVersionEvent(*state, tenantID, ev)
					},
					Finish: func(state **policyVersionState) { retainPolicyVersionText(*state) },
				})
			return err
		})
	if err == nil {
		a.policyVersionMemo.prune(policyVersionMemoMaxTenants)
	}
	return result, err
}

func (a *API) replayPolicyVersions(ctx context.Context, tenantID string, first uint64) (*policyVersionState, uint64, error) {
	state := &policyVersionState{items: map[string]*policyVersionResponse{}, activeByKind: map[string]string{}}
	through, err := a.log.LastSequence(ctx)
	if err != nil {
		return nil, 0, err
	}
	err = a.log.ReplayTenantTailThrough(ctx, tenantID, first, through,
		[]string{policyVersionAuthoredEventType, policyVersionActivatedEventType, policyVersionRolledBackEventType}, func(ev events.Event) error {
			return foldPolicyVersionEvent(state, tenantID, ev)
		})
	if err != nil {
		return nil, 0, err
	}
	retainPolicyVersionText(state)
	return state, through, nil
}

// foldPolicyVersionEvent applies one policy-version event to the projection.
// Full rebuilds and incremental catch-ups fold through this single function, so
// the two paths cannot disagree about an event's meaning.
func foldPolicyVersionEvent(state *policyVersionState, tenantID string, ev events.Event) error {
	if ev.TenantID != tenantID {
		return nil
	}
	switch ev.Type {
	case policyVersionAuthoredEventType:
		var pl policyVersionAuthoredEvent
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return fmt.Errorf("policy version authored event: %w", err)
		}
		if pl.ID == "" || pl.Kind == "" || pl.ModuleSHA256 == "" {
			return fmt.Errorf("policy version authored event is missing id, kind, or module hash")
		}
		createdAt := ev.Time
		rec := &policyVersionResponse{
			ID: pl.ID, TenantID: ev.TenantID, Kind: pl.Kind, Module: pl.Module,
			ModuleSHA256: pl.ModuleSHA256, Package: pl.Package, Query: pl.Query,
			Description: pl.Description, ChangeRef: pl.ChangeRef, EvidenceRefs: cloneStrings(pl.EvidenceRefs),
			Status: "draft", CreatedBy: pl.Author, CreatedAt: &createdAt, UpdatedAt: &createdAt,
			moduleEventID: ev.ID,
		}
		if _, exists := state.items[pl.ID]; !exists {
			state.order = append(state.order, pl.ID)
		}
		state.items[pl.ID] = rec
	case policyVersionActivatedEventType:
		var pl policyVersionActivatedEvent
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return fmt.Errorf("policy version activated event: %w", err)
		}
		rec := state.items[pl.ID]
		if rec == nil {
			return fmt.Errorf("policy version activation references unknown version %q", pl.ID)
		}
		if activeID := state.activeByKind[pl.Kind]; activeID != "" && activeID != rec.ID {
			if active := state.items[activeID]; active != nil && active.Status == "active" {
				active.Status = "inactive"
				active.Active = false
				active.UpdatedAt = timePtr(ev.Time)
			}
		}
		rec.Status = "active"
		rec.Active = true
		rec.ActivatedBy = pl.ActivatedBy
		rec.ActivatedAt = timePtr(ev.Time)
		rec.UpdatedAt = timePtr(ev.Time)
		rec.previousID = pl.PreviousID
		rec.previousModule = pl.PreviousModule
		rec.previousInfo = policy.ModuleInfo{Kind: policy.DryRunKind(pl.Kind), ModuleSHA256: pl.PreviousModuleSHA256, Package: pl.PreviousPackage, Query: pl.PreviousQuery}
		state.activeByKind[pl.Kind] = rec.ID
	case policyVersionRolledBackEventType:
		var pl policyVersionRolledBackEvent
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return fmt.Errorf("policy version rolled-back event: %w", err)
		}
		if rec := state.items[pl.ID]; rec != nil {
			rec.Status = "rolled_back"
			rec.Active = false
			rec.RollbackToID = pl.RollbackToID
			rec.RolledBackAt = timePtr(ev.Time)
			rec.UpdatedAt = timePtr(ev.Time)
		}
		if activeID := state.activeByKind[pl.Kind]; activeID != "" && activeID != pl.ID {
			if active := state.items[activeID]; active != nil && active.Status == "active" {
				active.Status = "inactive"
				active.Active = false
				active.UpdatedAt = timePtr(ev.Time)
			}
		}
		target := &policyVersionResponse{
			ID: pl.RollbackToID, TenantID: ev.TenantID, Kind: pl.Kind, Module: pl.RollbackToModule,
			ModuleSHA256: pl.RollbackToModuleSHA256, Package: pl.RollbackToPackage, Query: pl.RollbackToQuery,
			Description: "Rollback target for " + pl.ID, EvidenceRefs: cloneStrings(pl.EvidenceRefs),
			Status: "active", Active: true, CreatedBy: pl.RolledBackBy, ActivatedBy: pl.RolledBackBy,
			CreatedAt: timePtr(ev.Time), ActivatedAt: timePtr(ev.Time), UpdatedAt: timePtr(ev.Time),
			RollbackFromID: pl.ID, moduleEventID: ev.ID,
		}
		if existing := state.items[target.ID]; existing != nil {
			target.CreatedAt = existing.CreatedAt
			target.CreatedBy = existing.CreatedBy
		} else {
			state.order = append(state.order, target.ID)
		}
		state.items[target.ID] = target
		state.activeByKind[pl.Kind] = target.ID
	}
	return nil
}

// copyPolicyVersionState deep-copies the projection so an incremental catch-up
// folds onto a private copy: it clones every *policyVersionResponse record (a
// value copy plus its EvidenceRefs slice), because the fold mutates records in
// place — including flipping a previously active record to inactive — and the
// cached pointers are shared READ-ONLY with callers.
func copyPolicyVersionState(in *policyVersionState) *policyVersionState {
	out := &policyVersionState{
		items:        map[string]*policyVersionResponse{},
		activeByKind: map[string]string{},
	}
	if in == nil {
		return out
	}
	out.order = append([]string(nil), in.order...)
	for id, rec := range in.items {
		if rec == nil {
			continue
		}
		clone := *rec
		clone.EvidenceRefs = cloneStrings(rec.EvidenceRefs)
		out.items[id] = &clone
	}
	for k, v := range in.activeByKind {
		out.activeByKind[k] = v
	}
	return out
}

func policyVersionPublic(in policyVersionResponse) policyVersionResponse {
	in.RollbackAvailable = in.Active && in.Status == "active" && strings.TrimSpace(in.previousModule) != ""
	in.previousID = ""
	in.previousModule = ""
	in.previousInfo = policy.ModuleInfo{}
	in.EvidenceRefs = cloneStrings(in.EvidenceRefs)
	return in
}

func policyVersionListItem(in policyVersionResponse) policyVersionResponse {
	in = policyVersionPublic(in)
	in.Module = ""
	return in
}

func checkPolicyVersionBudget(state *policyVersionState, module string) error {
	if len(module) > policyVersionMaxModuleBytes {
		return errStatus(http.StatusRequestEntityTooLarge, "policy module exceeds 64 KiB")
	}
	// Leave one slot for a rollback to the boot module if no retained version
	// with that hash exists yet. Later rollbacks reuse an existing version ID.
	if state != nil && len(state.order) >= policyVersionMaxPerTenant-1 {
		return errStatus(http.StatusConflict, "tenant policy version limit reached")
	}
	return nil
}

// retainPolicyVersionText bounds the module text a tenant's projection keeps
// in memory (C0097). History is never refused: a tenant whose versions were
// authored before the limits existed still loads, lists, activates and rolls
// back. The active versions keep their text and the module a rollback would
// restore; the newest other versions keep theirs within the per-tenant
// version and byte budget; every other version's text is withheld and read
// back from its own event when an activation needs it.
func retainPolicyVersionText(state *policyVersionState) {
	if state == nil {
		return
	}
	active := map[string]bool{}
	kept, bytes := 0, 0
	for _, id := range state.activeByKind {
		active[id] = true
		if rec := state.items[id]; rec != nil {
			kept++
			bytes += len(rec.Module)
		}
	}
	for i := len(state.order) - 1; i >= 0; i-- {
		rec := state.items[state.order[i]]
		if rec == nil || active[rec.ID] {
			continue
		}
		rec.previousModule = ""
		if rec.moduleWithheld {
			continue
		}
		if kept < policyVersionMaxPerTenant && bytes+len(rec.Module) <= policyVersionMaxPerTenant*policyVersionMaxModuleBytes {
			kept++
			bytes += len(rec.Module)
			continue
		}
		if rec.moduleEventID != "" {
			rec.Module = ""
			rec.moduleWithheld = true
		}
	}
}

// policyVersionModuleText returns a version's module text, reading a withheld
// one back from the event that recorded it. The event must be this tenant's,
// name this version and carry its module hash, so a read-back can never
// substitute another module.
func (a *API) policyVersionModuleText(ctx context.Context, rec *policyVersionResponse) (string, error) {
	if rec == nil {
		return "", errStatus(http.StatusNotFound, "policy version not found")
	}
	if !rec.moduleWithheld {
		return rec.Module, nil
	}
	if text, ok := a.policyModuleText.get(rec.TenantID, rec.ID, rec.ModuleSHA256); ok {
		return text, nil
	}
	if a.log == nil {
		return "", errStatus(http.StatusServiceUnavailable, "policy version event log is not configured")
	}
	ev, found, err := a.log.EventByID(ctx, rec.moduleEventID)
	if err != nil {
		return "", err
	}
	if !found || ev.TenantID != rec.TenantID {
		return "", fmt.Errorf("policy: the event that recorded version %s is not retained", rec.ID)
	}
	var text, hash string
	switch ev.Type {
	case policyVersionAuthoredEventType:
		var pl policyVersionAuthoredEvent
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return "", fmt.Errorf("policy version authored event: %w", err)
		}
		if pl.ID != rec.ID {
			return "", fmt.Errorf("policy: event %s does not record version %s", ev.ID, rec.ID)
		}
		text, hash = pl.Module, pl.ModuleSHA256
	case policyVersionRolledBackEventType:
		var pl policyVersionRolledBackEvent
		if err := json.Unmarshal(ev.Data, &pl); err != nil {
			return "", fmt.Errorf("policy version rolled-back event: %w", err)
		}
		if pl.RollbackToID != rec.ID {
			return "", fmt.Errorf("policy: event %s does not record version %s", ev.ID, rec.ID)
		}
		text, hash = pl.RollbackToModule, pl.RollbackToModuleSHA256
	default:
		return "", fmt.Errorf("policy: event %s does not record a module", ev.ID)
	}
	if hash != rec.ModuleSHA256 || strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("policy: event %s does not hold version %s's module", ev.ID, rec.ID)
	}
	a.policyModuleText.put(rec.TenantID, rec.ID, rec.ModuleSHA256, text)
	return text, nil
}

// policyModuleTextCache keeps the few withheld module texts read back most
// recently, so a withheld active version is not re-read on every decision.
type policyModuleTextCache struct {
	mu    sync.Mutex
	order []string
	texts map[string]string
}

const policyModuleTextCacheEntries = 16

func (c *policyModuleTextCache) get(tenantID, id, hash string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	text, ok := c.texts[tenantID+"\x00"+id+"\x00"+hash]
	return text, ok
}

func (c *policyModuleTextCache) put(tenantID, id, hash, text string) {
	key := tenantID + "\x00" + id + "\x00" + hash
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.texts == nil {
		c.texts = map[string]string{}
	}
	if _, ok := c.texts[key]; ok {
		return
	}
	c.texts[key] = text
	c.order = append(c.order, key)
	for len(c.order) > policyModuleTextCacheEntries {
		delete(c.texts, c.order[0])
		c.order = c.order[1:]
	}
}

func policyRollbackTargetID(state *policyVersionState, currentID, kind, moduleHash string) string {
	if state == nil {
		return ""
	}
	for _, id := range state.order {
		if id == currentID {
			continue
		}
		if rec := state.items[id]; rec != nil && rec.Kind == kind && rec.ModuleSHA256 == moduleHash {
			return id
		}
	}
	return ""
}

func decodePolicyVersionActionRequest(r *http.Request, missingReason string) (policyVersionActionRequest, error) {
	var req policyVersionActionRequest
	if err := decodeJSON(r, &req); err != nil {
		return policyVersionActionRequest{}, errWithStatus(http.StatusBadRequest, err)
	}
	req.Reason = trimPolicyText(req.Reason, 500)
	if req.Reason == "" {
		return policyVersionActionRequest{}, errStatus(http.StatusBadRequest, missingReason)
	}
	refs, err := normalizePolicyEvidenceRefs(req.EvidenceRefs)
	if err != nil {
		return policyVersionActionRequest{}, err
	}
	req.EvidenceRefs = refs
	return req, nil
}

func normalizePolicyVersionKind(kind string) (policy.DryRunKind, error) {
	switch policy.DryRunKind(strings.TrimSpace(kind)) {
	case "", policy.DryRunKindLifecycle:
		return policy.DryRunKindLifecycle, nil
	default:
		return "", errStatus(http.StatusBadRequest, "live activation currently supports lifecycle policy versions")
	}
}

func normalizePolicyVersionID(id string) (string, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return guuid.NewString(), nil
	}
	if _, err := guuid.Parse(id); err != nil {
		return "", errStatus(http.StatusBadRequest, "id must be a UUID")
	}
	return id, nil
}

func normalizePolicyEvidenceRefs(refs []string) ([]string, error) {
	out := make([]string, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref = trimPolicyText(ref, 260)
		if ref == "" {
			return nil, errStatus(http.StatusBadRequest, "evidence_refs values must be non-empty strings")
		}
		if !seen[ref] {
			out = append(out, ref)
			seen[ref] = true
		}
	}
	if len(out) > 30 {
		return nil, errStatus(http.StatusBadRequest, "evidence_refs accepts at most 30 values")
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func trimPolicyText(s string, max int) string {
	s = strings.TrimSpace(s)
	if max > 0 && len(s) > max {
		return s[:max]
	}
	return s
}

func policyVersionSortTime(v policyVersionResponse) time.Time {
	if v.CreatedAt != nil {
		return *v.CreatedAt
	}
	if v.UpdatedAt != nil {
		return *v.UpdatedAt
	}
	return time.Time{}
}

func timePtr(t time.Time) *time.Time {
	out := t
	return &out
}

func cloneStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return append([]string(nil), in...)
}

// bindLifecyclePolicy shares the same event-derived projection between runtime
// decisions and operator readout. A fresh process and an existing replica both
// catch up before deciding; a missing log fails closed.
func (a *API) bindLifecyclePolicy() {
	live, ok := a.liveLifecyclePolicy()
	if !ok {
		return
	}
	bootModule, bootInfo := live.BootModule()
	live.SetModuleResolver(func(ctx context.Context, tenantID string) (string, policy.ModuleInfo, error) {
		state, err := a.policyVersions(ctx, tenantID)
		if err != nil {
			return "", policy.ModuleInfo{}, err
		}
		id := state.activeByKind[string(policy.DryRunKindLifecycle)]
		if id == "" {
			return bootModule, bootInfo, nil
		}
		rec := state.items[id]
		if rec == nil || !rec.Active || rec.Status != "active" {
			return "", policy.ModuleInfo{}, fmt.Errorf("policy: active version is incomplete")
		}
		text, err := a.policyVersionModuleText(ctx, rec)
		if err != nil || strings.TrimSpace(text) == "" {
			return "", policy.ModuleInfo{}, fmt.Errorf("policy: active version is incomplete")
		}
		return text, policy.ModuleInfo{Kind: policy.DryRunKindLifecycle, ModuleSHA256: rec.ModuleSHA256, Package: rec.Package, Query: rec.Query}, nil
	})
}

// Compile before taking the tenant's cross-replica command lock. The callback
// re-reads event-derived state and refuses changes since preparation, preserving
// the read/validate/append ordering for each tenant.
func (a *API) mutatePolicyVersion(w http.ResponseWriter, r *http.Request, idempotencyKey string, prepare func(context.Context, string) error, fn func(context.Context, string) (int, any, error)) {
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.store == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "policy version storage is not configured")
		}
		for attempt := 0; attempt < 3; attempt++ {
			if err := prepare(ctx, tenantID); err != nil {
				if err == errPolicyVersionStateChanged {
					continue
				}
				return 0, nil, err
			}
			var status int
			var body any
			err := a.store.WithPolicyVersionLock(ctx, tenantID, func(ctx context.Context) error {
				var err error
				status, body, err = fn(ctx, tenantID)
				return err
			})
			if err == errPolicyVersionStateChanged {
				continue
			}
			return status, body, err
		}
		return 0, nil, errStatus(http.StatusConflict, "policy version changed; retry the command")
	})
}

func policyVersionCompileError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return errStatus(http.StatusServiceUnavailable, "policy compilation did not complete within its deadline")
	}
	return errStatusFrom(http.StatusBadRequest, err)
}

// decidePolicyChange records, and where a second person decides first asks for, one change of
// the rule that decides certificate requests.
func (a *API) decidePolicyChange(ctx context.Context, tenantID, action, id, activeID string, state *policyVersionState, command, reason string, to, from policy.ModuleInfo) (ruleDecision, error) {
	since := ""
	if active := state.items[activeID]; active != nil && active.UpdatedAt != nil {
		since = active.UpdatedAt.UTC().Format(time.RFC3339Nano)
	}
	verb := "Activate"
	if action == "rollback" {
		verb = "Go back from"
	}
	return ruleDecision{versionID: id}, a.decideGovernanceChange(ctx, tenantID, changeRequester(ctx), command, governedChange{
		Change: "policy." + action, ResourceKind: "policy_version", Action: action, ResourceID: id,
		Name: "certificate request rule " + id, From: from.ModuleSHA256 + "@" + since, Reason: reason,
		Statement: []string{
			fmt.Sprintf("%s rule version %s.", verb, id),
			fmt.Sprintf("Every certificate request is then decided by the rule %s instead of %s.", shortDigest(to.ModuleSHA256), shortDigest(from.ModuleSHA256)),
		},
	})
}

// ruleDecision is the decision about one activation or rollback of a rule. Only
// decidePolicyChange makes one, and without it no such event is written.
type ruleDecision struct{ versionID string }

// appendRuleChange writes the event that changes which rule is in force.
func (a *API) appendRuleChange(ctx context.Context, tenantID, eventType string, payload []byte, decision ruleDecision) (events.Event, error) {
	var changed struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(payload, &changed); err != nil || decision.versionID == "" || changed.ID != decision.versionID {
		return events.Event{}, errStatus(http.StatusForbidden, "this rule change has no decision")
	}
	return a.writePolicyVersionEvent(ctx, tenantID, eventType, payload)
}

func shortDigest(sha256 string) string { return "sha256:" + sha256[:min(12, len(sha256))] }
