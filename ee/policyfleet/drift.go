// SPDX-License-Identifier: LicenseRef-trstctl-EE

package policyfleet

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
)

// Exemptions lists the exemptions of this installation, newest first.
func (s *Service) Exemptions(ctx context.Context, tenantID string) ([]*Exemption, error) {
	return list[*Exemption](ctx, s, tenantID, kindExemption)
}

func (s *Service) newExemption(id, centerID, by string, k Keep) (*Exemption, error) {
	person, err := text("the person who answers for the exemption", k.AccountableOwner, maxNameRunes)
	if err != nil {
		return nil, err
	}
	reason, err := text("the reason", k.Reason, maxTextRunes)
	if err != nil {
		return nil, err
	}
	control, err := text("what protects instead", k.CompensatingControl, maxTextRunes)
	if err != nil {
		return nil, err
	}
	if !k.EndsAt.After(s.now()) || k.EndsAt.After(s.now().Add(maxExemptionTerm)) {
		return nil, refuse("Set the end of the exemption in the future, at most a year ahead.")
	}
	return &Exemption{ID: id, CenterID: centerID, Object: k.ref(), AccountableOwner: person, Reason: reason,
		CompensatingControl: control, EndsAt: utc(k.EndsAt), GrantedBy: by, GrantedAt: s.now()}, nil
}

// ExemptionRequest keeps a local change for a time.
type ExemptionRequest struct {
	CenterID string `json:"center_id"`
	Keep
}

// Exempt records an exemption for a setting of the applied release.
func (s *Service) Exempt(ctx context.Context, tenantID, id, by string, req ExemptionRequest) (*Exemption, error) {
	if err := s.writable(); err != nil {
		return nil, err
	}
	e, err := s.newExemption(id, req.CenterID, by, req.Keep)
	if err != nil {
		return nil, err
	}
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		c, err := oneTx[*Center](ctx, tx, tenantID, kindCenter, req.CenterID)
		if err != nil {
			return nil, err
		}
		if err := active(c); err != nil {
			return nil, err
		}
		top := c.applied()
		if top == nil || !slices.Contains(refsOf(top.ChangeSet), e.Object) {
			return nil, refuse("Name a setting of the release that is applied here.")
		}
		all, err := loadTx[*Exemption](ctx, tx, tenantID, kindExemption, "")
		if err != nil {
			return nil, err
		}
		for _, other := range all {
			if other.ID == id {
				e = other
				return nil, nil
			}
			if other.CenterID == e.CenterID && other.Object == e.Object && other.open(s.now()) {
				return nil, refuseAs(http.StatusConflict, "An open exemption already covers this setting. Close it first.")
			}
		}
		out := []pending{event(EventExemptionMade, e)}
		if i := slices.Index(c.Drift, e.Object); i >= 0 {
			c.Drift = slices.Delete(c.Drift, i, i+1)
			out = append(out, s.saved(EventDriftChecked, tenantID, c))
		} else if c.URL != "" && s.Outbox != nil {
			out[0].send = func(ctx context.Context, tx pgx.Tx) error { return s.queueReport(ctx, tx, tenantID, c.ID) }
		}
		return out, nil
	})
	return e, err
}

// Close ends an exemption with the evidence of how it was closed. The setting
// has to be as the release says again, unless no applied release holds it.
func (s *Service) Close(ctx context.Context, tenantID, id, by, evidence string) (*Exemption, error) {
	evidence, err := text("the evidence that the exemption was closed", evidence, maxTextRunes)
	if err != nil {
		return nil, err
	}
	e, err := one[*Exemption](ctx, s, tenantID, kindExemption, id)
	if err != nil {
		return nil, err
	}
	if e.ClosedAt != nil {
		return e, nil
	}
	verified := "No applied release holds the setting any more."
	c, err := s.Center(ctx, tenantID, e.CenterID)
	if err != nil {
		return nil, err
	}
	if top := c.applied(); top != nil && c.EndedAt == nil {
		changes := only(top.ChangeSet, func(r Ref) bool { return r == e.Object })
		if changes.Objects() > 0 {
			differs, err := s.differing(ctx, tenantID, changes)
			if err != nil {
				return nil, err
			}
			if len(differs) > 0 {
				return nil, refuseAs(http.StatusConflict, "The setting still differs from release %d. Apply the release again, or wait for a release that holds the local value.", top.Number)
			}
			verified = "Read back as release " + top.Name + " says."
		}
	}
	at := s.now()
	e.ClosedBy, e.ClosedAt, e.ClosureEvidence = by, &at, evidence
	if utf8.RuneCountInString(evidence)+len(verified) < maxTextRunes {
		e.ClosureEvidence = evidence + " " + verified
	}
	err = s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
		p := event(EventExemptionClosed, e)
		if c.URL != "" && s.Outbox != nil && c.EndedAt == nil {
			p.send = func(ctx context.Context, tx pgx.Tx) error { return s.queueReport(ctx, tx, tenantID, c.ID) }
		}
		return []pending{p}, nil
	})
	return e, err
}

// differing lists the objects of a change set that this installation does not
// hold as the set says. Each is read on its own, so that one that cannot be
// compared, because the installation has moved past it, counts as different and
// does not hide the others.
func (s *Service) differing(ctx context.Context, tenantID string, changes api.ChangeSet) ([]Ref, error) {
	var out []Ref
	for _, ref := range refsOf(changes) {
		states, err := s.changes().CompareChanges(ctx, tenantID, only(changes, func(r Ref) bool { return r == ref }))
		if status := api.ErrorStatus(err); err != nil && (status < http.StatusBadRequest || status >= http.StatusInternalServerError) {
			return nil, err
		}
		if err != nil || slices.ContainsFunc(states, func(x api.BaselineObjectState) bool { return x.Status != api.BaselineInSync }) {
			out = append(out, ref)
		}
	}
	return out, nil
}

// CheckDrift compares the applied release of one center with what this
// installation holds, records what differs without an exemption and tells of it.
func (s *Service) CheckDrift(ctx context.Context, tenantID, centerID string) (*Center, error) {
	c, err := s.Center(ctx, tenantID, centerID)
	if err != nil {
		return nil, err
	}
	top := c.applied()
	if c.EndedAt != nil || top == nil || c.State == StateApplying || c.State == StatePartial || c.State == StateFailed || c.State == StatePending {
		return c, nil
	}
	exemptions, err := s.Exemptions(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	excused := map[Ref]bool{}
	for _, e := range exemptions {
		if e.CenterID == centerID && e.open(s.now()) {
			excused[e.Object] = true
		}
	}
	differs, err := s.differing(ctx, tenantID, top.ChangeSet)
	if err != nil {
		return nil, err
	}
	drift := []Ref{}
	for _, ref := range differs {
		if !excused[ref] {
			drift = append(drift, ref)
		}
	}
	return s.amend(ctx, tenantID, centerID, func(ctx context.Context, tx pgx.Tx, c *Center) (string, error) {
		if current := c.applied(); c.EndedAt != nil || current == nil || current.ReleaseID != top.ReleaseID || slices.Equal(drift, c.Drift) {
			return "", nil
		}
		fresh := slices.ContainsFunc(drift, func(r Ref) bool { return !slices.Contains(c.Drift, r) })
		at := s.now()
		c.Drift, c.DriftCheckedAt = drift, &at
		if fresh {
			names := make([]string, 0, len(drift))
			for _, r := range drift {
				names = append(names, strings.ReplaceAll(r.Kind, "_", " ")+" "+r.Key)
			}
			if err := s.tell(ctx, tx, tenantID, "drift\x00"+centerID+"\x00"+strings.Join(names, "\x00")+"\x00"+at.Format(time.RFC3339Nano), c.Name,
				"Local settings differ from release "+top.Name+" of "+c.Name+": "+strings.Join(names, ", ")+". Open Central policy to put them back or to record an exemption."); err != nil {
				return "", err
			}
		}
		return EventDriftChecked, nil
	})
}

// ExpireExemptions announces every open exemption whose time is over.
func (s *Service) ExpireExemptions(ctx context.Context, tenantID string) error {
	all, err := s.Exemptions(ctx, tenantID)
	if err != nil {
		return err
	}
	var failures []error
	for _, e := range all {
		if e.ClosedAt != nil || e.ExpiryTold || e.EndsAt.After(s.now()) {
			continue
		}
		e.ExpiryTold = true
		failures = append(failures, s.change(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) ([]pending, error) {
			if err := s.tell(ctx, tx, tenantID, "expired\x00"+e.ID, e.Object.Key,
				"The exemption of "+strings.ReplaceAll(e.Object.Kind, "_", " ")+" "+e.Object.Key+" has ended. The setting counts as drift again; put it back or record a new exemption."); err != nil {
				return nil, err
			}
			return []pending{event(EventExemptionExpired, e)}, nil
		}))
	}
	return errors.Join(failures...)
}

// tell queues a notification with the outbox, so that it survives a restart.
func (s *Service) tell(ctx context.Context, tx pgx.Tx, tenantID, what, subject, detail string) error {
	if s.Outbox == nil {
		return nil
	}
	key := "policy-fleet:" + crypto.SHA256Hex([]byte(what))
	if len(subject) == 0 {
		subject = uuid.Nil.String()
	}
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindPolicyDrift, TenantID: tenantID, OperationID: key,
		Subject: subject, Severity: notify.AlertSeverityWarning, Detail: detail})
	if err != nil {
		return err
	}
	_, err = s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: tenantID, Destination: notify.DestinationResponse,
		IdempotencyKey: key, Payload: payload})
	return err
}
