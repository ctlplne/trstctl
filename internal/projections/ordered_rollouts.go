// SPDX-License-Identifier: BUSL-1.1

package projections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/orderedrollout"
	"trstctl.com/trstctl/internal/store"
)

// The events of ordered rollouts. A run is recorded as its whole state after
// each change, so a later release that decides differently rebuilds the same past.
const (
	EventOrderedRolloutSaved   = "ordered_rollout.saved"
	EventOrderedRolloutHeld    = "ordered_rollout.held"
	EventOrderedRolloutEnded   = "ordered_rollout.ended"
	EventOrderedRolloutRun     = "ordered_rollout.run_recorded"
	EventOrderedRolloutKeyCopy = "ordered_rollout.key_copy_recorded"
)

// OrderedRolloutSaved is the payload of ordered_rollout.saved.
type OrderedRolloutSaved struct {
	ID         string          `json:"id"`
	IdentityID string          `json:"identity_id"`
	Name       string          `json:"name"`
	Revision   int             `json:"revision"`
	Plan       json.RawMessage `json:"plan"`
	By         string          `json:"by,omitempty"`
}

// OrderedRolloutHeld is the payload of ordered_rollout.held. An empty why lets
// automatic runs again.
type OrderedRolloutHeld struct {
	ID  string `json:"id"`
	Why string `json:"why,omitempty"`
}

// OrderedRolloutEnded is the payload of ordered_rollout.ended.
type OrderedRolloutEnded struct {
	ID     string `json:"id"`
	By     string `json:"by,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// OrderedRolloutLeftOut is what a person said about a unit that they left out.
type OrderedRolloutLeftOut struct {
	DestinationID string `json:"destination_id"`
	UnitID        string `json:"unit_id"`
	Reason        string `json:"reason"`
	By            string `json:"by,omitempty"`
}

// OrderedRolloutRunRecorded is the payload of ordered_rollout.run_recorded.
// State is the run without the reasons that people wrote; those are in LeftOut.
type OrderedRolloutRunRecorded struct {
	RunID    string          `json:"run_id"`
	Happened string          `json:"happened"`
	By       string          `json:"by,omitempty"`
	Reason   string          `json:"reason,omitempty"`
	Plan     json.RawMessage `json:"plan"`
	State    json.RawMessage `json:"state"`
	// KeptUnits names the jobs whose units did not change and are not repeated in State.
	KeptUnits []string                `json:"kept_units,omitempty"`
	LeftOut   []OrderedRolloutLeftOut `json:"left_out,omitempty"`
}

// OrderedRolloutKeyCopyRecorded is the payload of ordered_rollout.key_copy_recorded.
// The sealed bytes are in no event: an event is kept for good.
type OrderedRolloutKeyCopyRecorded struct {
	RunID         string `json:"run_id"`
	RolloutID     string `json:"rollout_id"`
	DestinationID string `json:"destination_id"`
	AgentID       string `json:"agent_id"`
	Fingerprint   string `json:"fingerprint"`
	OfferSHA256   string `json:"offer_sha256"`
	SealedSHA256  string `json:"sealed_sha256"`
}

var orderedRolloutEventTypes = []string{EventOrderedRolloutSaved, EventOrderedRolloutHeld,
	EventOrderedRolloutEnded, EventOrderedRolloutRun, EventOrderedRolloutKeyCopy}

func init() {
	for _, t := range orderedRolloutEventTypes {
		knownSchemaVersions[t] = map[int]bool{1: true}
	}
}

func (p *Projector) applyOrderedRolloutTx(ctx context.Context, tx pgx.Tx, e events.Event) (bool, error) {
	decode := func(into any) error {
		if err := json.Unmarshal(e.Data, into); err != nil {
			return fmt.Errorf("projections: decode %s: %w", e.Type, err)
		}
		return nil
	}
	switch e.Type {
	case EventOrderedRolloutSaved:
		var v OrderedRolloutSaved
		if err := decode(&v); err != nil {
			return true, err
		}
		if v.ID == "" || v.IdentityID == "" || v.Revision < 1 {
			return true, errors.New("projections: a saved rollout needs an ID, a certificate and a revision")
		}
		return true, p.store.ApplyOrderedRolloutSavedTx(ctx, tx, e.TenantID, store.OrderedRollout{ID: v.ID, IdentityID: v.IdentityID,
			Name: v.Name, Revision: v.Revision, Plan: v.Plan,
			CreatedBy: v.By, UpdatedAt: e.Time}, e.Sequence)
	case EventOrderedRolloutHeld:
		var v OrderedRolloutHeld
		if err := decode(&v); err != nil {
			return true, err
		}
		return true, p.store.ApplyOrderedRolloutHeldTx(ctx, tx, e.TenantID, v.ID, v.Why, e.Time, e.Sequence)
	case EventOrderedRolloutEnded:
		var v OrderedRolloutEnded
		if err := decode(&v); err != nil {
			return true, err
		}
		return true, p.store.ApplyOrderedRolloutEndedTx(ctx, tx, e.TenantID, v.ID, e.Time, e.Sequence)
	case EventOrderedRolloutRun:
		var v OrderedRolloutRunRecorded
		if err := decode(&v); err != nil {
			return true, err
		}
		return true, p.applyOrderedRolloutRunTx(ctx, tx, e, v)
	case EventOrderedRolloutKeyCopy:
		var v OrderedRolloutKeyCopyRecorded
		if err := decode(&v); err != nil {
			return true, err
		}
		return true, p.store.ApplyOrderedRolloutKeyCopyTx(ctx, tx, e.TenantID, store.OrderedRolloutKeyCopy{RunID: v.RunID,
			RolloutID: v.RolloutID, DestinationID: v.DestinationID, AgentID: v.AgentID, Fingerprint: v.Fingerprint,
			OfferSHA256: v.OfferSHA256, SealedSHA256: v.SealedSHA256, MadeAt: e.Time}, e.Sequence)
	}
	return false, nil
}

func (p *Projector) applyOrderedRolloutRunTx(ctx context.Context, tx pgx.Tx, e events.Event, v OrderedRolloutRunRecorded) error {
	var run orderedrollout.Run
	if err := json.Unmarshal(v.State, &run); err != nil {
		return fmt.Errorf("projections: decode the run of %s: %w", e.Type, err)
	}
	if run.ID == "" || run.ID != v.RunID || run.RolloutID == "" || run.IdentityID == "" {
		return errors.New("projections: a recorded run does not name itself")
	}
	for i := range run.LeftOut {
		for _, said := range v.LeftOut {
			if said.DestinationID == run.LeftOut[i].DestinationID && said.UnitID == run.LeftOut[i].UnitID {
				run.LeftOut[i].Reason = said.Reason
			}
		}
	}
	// The units rows are written from what changed; the state keeps all of them.
	changed := orderedRolloutUnits(run)
	if len(v.KeptUnits) > 0 {
		before, err := p.store.OrderedRolloutRunStateTx(ctx, tx, e.TenantID, run.ID)
		// A run that the read model never took up stays so, and stops nothing.
		if err != nil && !store.IsNotFound(err) {
			return fmt.Errorf("projections: the run before %s: %w", e.Type, err)
		}
		if err == nil {
			var was orderedrollout.Run
			if err := json.Unmarshal(before, &was); err != nil {
				return fmt.Errorf("projections: decode the run before %s: %w", e.Type, err)
			}
			orderedrollout.Restore(was, &run, v.KeptUnits)
		}
	}
	state, err := json.Marshal(run)
	if err != nil {
		return err
	}
	var ended *time.Time
	if run.Step.Over() {
		ended = &run.EndedAt
	}
	return p.store.ApplyOrderedRolloutRunTx(ctx, tx, e.TenantID, store.OrderedRolloutRun{ID: run.ID, RolloutID: run.RolloutID,
		IdentityID: run.IdentityID, Step: string(run.Step), Status: string(run.Status), Sequence: run.Sequence,
		Plan: v.Plan, State: state, StartedAt: run.StartedAt, ChangedAt: run.ChangedAt, EndedAt: ended, Cleaned: run.Cleaned},
		changed, e.Sequence)
}

// orderedRolloutUnits is the latest that each unit said, over all phases of the
// run: a job that was asked later knows more.
func orderedRolloutUnits(run orderedrollout.Run) []store.OrderedRolloutUnit {
	latest := map[[2]string]store.OrderedRolloutUnit{}
	for _, job := range run.Jobs {
		for _, u := range job.Units {
			key := [2]string{job.DestinationID, u.ID}
			at := u.At
			if at.IsZero() {
				at = job.SentAt
			}
			if have, ok := latest[key]; ok && !have.SeenAt.Before(at) {
				continue
			}
			latest[key] = store.OrderedRolloutUnit{DestinationID: job.DestinationID, UnitID: u.ID, Name: u.Name, Kind: u.Kind,
				Version: u.Version, Phase: string(job.Phase), State: string(u.State), Active: u.Active, Why: u.Why, Next: u.Next, SeenAt: at}
		}
	}
	out := make([]store.OrderedRolloutUnit, 0, len(latest))
	for _, u := range latest {
		out = append(out, u)
	}
	return out
}

func addOrderedRolloutPrivacyPolicies(policies map[privacyEventPolicyKey]events.PrivacyEventPolicy) {
	const opaque, clear, id, values = events.PrivacyFieldOpaqueExact, events.PrivacyFieldFreeTextClear,
		events.PrivacyFieldIdentityExact, events.PrivacyFieldJSONIdentityValues
	policies[privacyEventPolicyKey{EventOrderedRolloutSaved, 1}] = privacyRules(privacyRule("/id", opaque),
		privacyRule("/identity_id", opaque), privacyRule("/name", clear), privacyRule("/revision", opaque),
		privacyRule("/plan", values), privacyRule("/by", id))
	policies[privacyEventPolicyKey{EventOrderedRolloutHeld, 1}] = privacyRules(privacyRule("/id", opaque), privacyRule("/why", clear))
	policies[privacyEventPolicyKey{EventOrderedRolloutEnded, 1}] = privacyRules(privacyRule("/id", opaque),
		privacyRule("/by", id), privacyRule("/reason", clear))
	policies[privacyEventPolicyKey{EventOrderedRolloutRun, 1}] = privacyRules(privacyRule("/run_id", opaque),
		privacyRule("/happened", opaque), privacyRule("/by", id), privacyRule("/reason", clear), privacyRule("/plan", values),
		privacyRule("/state", opaque), privacyRule("/kept_units", opaque), privacyRule("/left_out/*/destination_id", opaque), privacyRule("/left_out/*/unit_id", opaque),
		privacyRule("/left_out/*/reason", clear), privacyRule("/left_out/*/by", id))
	policies[privacyEventPolicyKey{EventOrderedRolloutKeyCopy, 1}] = privacyRules(privacyRule("/run_id", opaque),
		privacyRule("/rollout_id", opaque), privacyRule("/destination_id", opaque), privacyRule("/agent_id", opaque),
		privacyRule("/fingerprint", opaque), privacyRule("/offer_sha256", opaque), privacyRule("/sealed_sha256", opaque))
}

func addOrderedRolloutPrivacyShapes(shapes map[privacyEventPolicyKey]events.PrivacyPayloadShape) {
	shapes[privacyEventPolicyKey{EventOrderedRolloutSaved, 1}] = privacyPayloadShape[OrderedRolloutSaved]()
	shapes[privacyEventPolicyKey{EventOrderedRolloutHeld, 1}] = privacyPayloadShape[OrderedRolloutHeld]()
	shapes[privacyEventPolicyKey{EventOrderedRolloutEnded, 1}] = privacyPayloadShape[OrderedRolloutEnded]()
	shapes[privacyEventPolicyKey{EventOrderedRolloutRun, 1}] = privacyPayloadShape[OrderedRolloutRunRecorded]()
	shapes[privacyEventPolicyKey{EventOrderedRolloutKeyCopy, 1}] = privacyPayloadShape[OrderedRolloutKeyCopyRecorded]()
}
