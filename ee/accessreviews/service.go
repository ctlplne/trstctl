// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

const chunkItems = 100

// Service does the work of the feature.
type Service struct {
	Store  *store.Store
	Log    *events.Log
	Outbox *orchestrator.Outbox
	Signer api.PQCCampaignClosureSigner
	// Mode answers the license at the moment of each act.
	Mode   func() license.Mode
	Logger *slog.Logger
	Now    func() time.Time

	mu  sync.Mutex
	api *api.API
	// tried is when each withdrawal that stayed open was last attempted.
	tried map[string]time.Time
}

// Attach gives the service the API whose rules its work follows.
func (s *Service) Attach(a *api.API) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.api = a
}

func (s *Service) attached() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.api != nil
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

type refusal struct {
	status   int
	sentence string
}

func (r refusal) Error() string { return r.sentence }

func refuse(format string, args ...any) error {
	return refuseAs(http.StatusBadRequest, format, args...)
}

func refuseAs(status int, format string, args ...any) error {
	return refusal{status, fmt.Sprintf(format, args...)}
}

func (s *Service) lapsed() bool { return s.Mode != nil && s.Mode() != license.ModeEnabled }

// writable refuses anything new once the license lapsed. What is open is finished.
func (s *Service) writable() error {
	if s.lapsed() {
		return refuseAs(http.StatusForbidden, "The Enterprise license is not in force now. You can finish, read and export open rounds; renew the license to start something new.")
	}
	return nil
}

func (s *Service) record(ctx context.Context, tenantID, eventType string, payload any) error {
	return record(ctx, s.Store, s.Log, tenantID, eventType, func(context.Context, pgx.Tx) (any, error) { return payload, nil })
}

func months(at time.Time, every int) *time.Time {
	if every <= 0 {
		return nil
	}
	next := at.AddDate(0, every, 0)
	return &next
}

// check completes a definition with its defaults and refuses one that cannot work.
func (s *Service) check(ctx context.Context, tenantID string, def *Definition) error {
	def.Name, def.EscalateTo, def.Scope.Value = strings.TrimSpace(def.Name), strings.TrimSpace(def.EscalateTo), strings.TrimSpace(def.Scope.Value)
	if def.Name == "" || len(def.Name) > 100 {
		return refuse("Give the review a name of at most 100 characters.")
	}
	switch def.Scope.Type {
	case ScopeDepartment, ScopeApplication:
		if def.Scope.Value == "" || len(def.Scope.Value) > 200 {
			return refuse("Name the %s as the owner records write it.", def.Scope.Type)
		}
	case ScopeOrganization, ScopeAdministrators:
		def.Scope.Value = ""
	default:
		return refuse("Choose what to review: organization, department, application or administrators.")
	}
	for _, kind := range def.Scope.Kinds {
		if !slices.Contains(allKinds, kind) {
			return refuse("Choose kinds of access from: %s.", strings.Join(allKinds, ", "))
		}
	}
	if def.Undecided == "" {
		def.Undecided = UndecidedLeave
	}
	if def.Undecided != UndecidedLeave && def.Undecided != UndecidedWithdraw {
		return refuse("Say what happens to what nobody decides: leave or withdraw.")
	}
	if def.EveryMonths < 0 || def.EveryMonths > 24 {
		return refuse("Repeat every 1 to 24 months, or give 0 for a review that runs once.")
	}
	if def.WindowDays == 0 {
		def.WindowDays = 14
	}
	if def.WindowDays < 1 || def.WindowDays > 180 {
		return refuse("A round stays open for 1 to 180 days.")
	}
	if def.RemindDays == 0 {
		def.RemindDays = min(7, def.WindowDays/2)
	}
	if def.EscalateDays == 0 {
		def.EscalateDays = min(3, def.WindowDays/3)
	}
	if def.RemindDays < 0 || def.EscalateDays < 0 || def.RemindDays >= def.WindowDays || def.EscalateDays > def.RemindDays {
		return refuse("Remind before the end of the window, and escalate no earlier than the reminder.")
	}
	if len(def.Reviewers) == 0 || len(def.Reviewers) > 10 {
		return refuse("Give 1 to 10 reviewer rules.")
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return err
	}
	person := func(subject, what string) error {
		if why, err := d.eligible(ctx, subject, nil); err != nil || why != "" {
			if err != nil {
				return err
			}
			return refuse("%s cannot be %s: %s.", subject, what, why)
		}
		return nil
	}
	for i := range def.Reviewers {
		rule := &def.Reviewers[i]
		switch rule.Kind {
		case RuleOwner, RuleManager:
			rule.Subjects, rule.Role = nil, ""
		case RuleNamed:
			rule.Role = ""
			if len(rule.Subjects) == 0 || len(rule.Subjects) > 50 {
				return refuse("A named rule needs 1 to 50 people.")
			}
			for _, subject := range rule.Subjects {
				if err := person(subject, "a reviewer"); err != nil {
					return err
				}
			}
		case RoleHolders:
			rule.Subjects = nil
			if rule.Role == "" {
				return refuse("Name the role whose holders review.")
			}
		default:
			return refuse("A reviewer rule is owner, manager, named or role.")
		}
	}
	if def.EscalateTo == "" {
		return refuse("Name who hears about rows that are still waiting before the end.")
	}
	return person(def.EscalateTo, "the person it escalates to")
}

// Define stores a new campaign. requestedBy is in whose name the worker
// withdraws access that no reviewer's own rights reach.
func (s *Service) Define(ctx context.Context, tenantID, id string, requestedBy authz.Principal, def Definition) (Campaign, error) {
	if err := s.writable(); err != nil {
		return Campaign{}, err
	}
	if err := s.check(ctx, tenantID, &def); err != nil {
		return Campaign{}, err
	}
	if def.FirstStart != nil && def.FirstStart.After(s.now().AddDate(2, 0, 0)) {
		return Campaign{}, refuse("Set the first start within two years.")
	}
	if def.FirstStart == nil {
		now := s.now()
		def.FirstStart = &now
	}
	if err := s.record(ctx, tenantID, EventCampaignDefined, CampaignDefined{CampaignID: id, Definition: def, RequestedBy: requestedBy.Subject, RequestedKey: requestedBy.TokenID}); err != nil {
		return Campaign{}, err
	}
	return s.campaign(ctx, tenantID, id)
}

// Stop starts no further rounds. It needs no license.
func (s *Service) Stop(ctx context.Context, tenantID, id string) (Campaign, error) {
	c, err := s.campaign(ctx, tenantID, id)
	if err != nil || c.StoppedAt != nil {
		return c, err
	}
	if err := s.record(ctx, tenantID, EventCampaignStopped, CampaignRef{CampaignID: id}); err != nil {
		return Campaign{}, err
	}
	return s.campaign(ctx, tenantID, id)
}

// Start begins the next round of a campaign. endsAt overrides the window.
func (s *Service) Start(ctx context.Context, tenantID, campaignID string, endsAt *time.Time) (Round, error) {
	if err := s.writable(); err != nil {
		return Round{}, err
	}
	c, err := s.campaign(ctx, tenantID, campaignID)
	if err != nil {
		return Round{}, err
	}
	if c.StoppedAt != nil {
		return Round{}, refuseAs(http.StatusConflict, "This review is stopped. Create a new one.")
	}
	rounds, err := s.rounds(ctx, tenantID, campaignID)
	if err != nil {
		return Round{}, err
	}
	now := s.now()
	number, previous := 1, ""
	if len(rounds) > 0 {
		last := rounds[0]
		if last.State != roundClosed {
			return Round{}, refuseAs(http.StatusConflict, "Round %d is still open. Close it, or wait for its end.", last.Number)
		}
		number, previous = last.Number+1, last.ID
	}
	ends := now.AddDate(0, 0, c.Definition.WindowDays)
	if endsAt != nil {
		if !endsAt.After(now) || endsAt.After(now.AddDate(0, 6, 0)) {
			return Round{}, refuse("Set the end of the round in the future, within six months.")
		}
		ends = endsAt.UTC()
	}
	id := uuid.NewSHA1(idSpace, []byte(fmt.Sprintf("%s\x00%d", campaignID, number))).String()
	// The scope is checked before anything is recorded: a round that cannot be
	// listed never starts.
	if _, _, err := s.collect(ctx, tenantID, id, c, previous); err != nil {
		return Round{}, err
	}
	if err := s.record(ctx, tenantID, EventRoundStarted, RoundStarted{RoundID: id, CampaignID: campaignID, Number: number,
		PreviousRound: previous, EndsAt: ends, NextStart: months(now, c.Definition.EveryMonths)}); err != nil {
		return Round{}, err
	}
	if err := s.open(ctx, tenantID, id); err != nil {
		return Round{}, err
	}
	return s.round(ctx, tenantID, id)
}

// open lists the rows of a round that is being collected. After a stop in the
// middle it runs again: rows that are there stay as they are.
func (s *Service) open(ctx context.Context, tenantID, roundID string) error {
	_, err := s.Store.WithNHIReviewActClaim(ctx, tenantID, roundID, "collect", func(ctx context.Context) error {
		round, err := s.round(ctx, tenantID, roundID)
		if err != nil || round.State != roundCollecting {
			return err
		}
		c, err := s.campaign(ctx, tenantID, round.CampaignID)
		if err != nil {
			return err
		}
		items, problems, err := s.collect(ctx, tenantID, roundID, c, round.PreviousRound)
		if err != nil {
			return err
		}
		for len(items) > 0 {
			n, size := 0, 0
			for n < len(items) && n < chunkItems && size < 128<<10 {
				size += 512 + len(items[n].Name) + len(strings.Join(items[n].Facts, "")) + len(items[n].Previous)
				n++
			}
			if err := s.record(ctx, tenantID, EventItemsAdded, ItemsAdded{RoundID: roundID, Items: items[:n]}); err != nil {
				return err
			}
			items = items[n:]
		}
		return s.record(ctx, tenantID, EventRoundOpened, RoundOpened{RoundID: roundID, Problems: problems})
	})
	if err != nil {
		return err
	}
	return s.notices(ctx, tenantID, roundID)
}

// authority says whether actor may decide the row now, and for whom.
func (s *Service) authority(ctx context.Context, d *directory, c Campaign, round Round, row Row, delegations []Delegation, actor string) (onBehalf, why string, err error) {
	independent, err := d.independent(ctx, actor, row.Concerned)
	if err != nil || !independent {
		return "", "This row is about your own access, so somebody else decides it.", err
	}
	if row.Reviewer != "" {
		independent, err = d.independent(ctx, row.Reviewer, row.Concerned)
		if err != nil || !independent {
			return "", "The reviewer of this row is not independent of it any more. An administrator gives it to somebody else.", err
		}
		if authz.SameApprovalPrincipal(actor, row.Reviewer) {
			return "", "", nil
		}
		for _, del := range delegations {
			if del.Reviewer != row.Reviewer || !authz.SameApprovalPrincipal(del.Delegate, actor) || !del.Active(s.now()) || !d.active(row.Reviewer) {
				continue
			}
			// Whoever a row concerns does not choose who decides it, also not ahead of the round.
			chosen, err := d.independent(ctx, del.CreatedBy, row.Concerned)
			if err != nil {
				return "", "", err
			}
			if !chosen {
				return "", "Somebody whom this row concerns named you as delegate, so it waits for " + row.Reviewer + " or for another delegate.", nil
			}
			return row.Reviewer, "", nil
		}
	}
	if round.EscalatedAt != nil && authz.SameApprovalPrincipal(actor, c.Definition.EscalateTo) {
		return row.Reviewer, "", nil
	}
	return "", "This row waits for " + firstNonEmpty(row.Reviewer, "a reviewer: an administrator assigns one") + ".", nil
}

// DecisionRequest is one row's decision as the reviewer gives it.
type DecisionRequest struct {
	ItemID      string     `json:"item_id"`
	Decision    string     `json:"decision"`
	Reason      string     `json:"reason,omitempty"`
	Accountable string     `json:"accountable,omitempty"`
	Control     string     `json:"control,omitempty"`
	EndsAt      *time.Time `json:"ends_at,omitempty"`
}

// Refused says why one row was not decided.
type Refused struct {
	ItemID string `json:"item_id"`
	Why    string `json:"why"`
	status int
}

// Decisions is what a request decided and what it could not.
type Decisions struct {
	Decided []string  `json:"decided"`
	Refused []Refused `json:"refused"`
}

func (s *Service) terms(ctx context.Context, d *directory, concerned []string, accountable, reason, control string, endsAt *time.Time) (string, error) {
	switch {
	case accountable == "" || strings.TrimSpace(reason) == "" || strings.TrimSpace(control) == "" || endsAt == nil:
		return "An exception needs an accountable owner, a reason, an end and what protects instead.", nil
	case !endsAt.After(s.now()) || endsAt.After(s.now().Add(maxException)):
		return "An exception ends in the future, at most one year ahead.", nil
	case !d.active(accountable):
		return "The accountable owner must be an active member.", nil
	}
	independent, err := d.independent(ctx, accountable, concerned)
	if err != nil || !independent {
		return "Somebody else than the holder of the access answers for it.", err
	}
	return "", nil
}

// Decide records the reviewer's decisions and takes away what they withdraw.
func (s *Service) Decide(ctx context.Context, tenantID, commandID, roundID string, actor authz.Principal, requests []DecisionRequest) (Decisions, error) {
	out := Decisions{Decided: []string{}, Refused: []Refused{}}
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return out, err
	}
	if len(requests) == 0 || len(requests) > 200 {
		return out, refuse("Decide 1 to 200 rows at a time.")
	}
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil {
		return out, err
	}
	c, err := s.campaign(ctx, tenantID, round.CampaignID)
	if err != nil {
		return out, err
	}
	if round.State != roundOpen || !s.now().Before(round.EndsAt) {
		return out, refuseAs(http.StatusConflict, "This round has ended. The next round lists this access again.")
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return out, err
	}
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return out, err
	}
	rows, err := s.rows(ctx, tenantID, roundID)
	if err != nil {
		return out, err
	}
	byID := map[string]Row{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	batch := ItemsDecided{RoundID: roundID}
	seen := map[string]bool{}
	for _, req := range requests {
		no := func(status int, why string) {
			out.Refused = append(out.Refused, Refused{ItemID: req.ItemID, Why: why, status: status})
		}
		row, ok := byID[req.ItemID]
		switch {
		case !ok || seen[req.ItemID]:
			no(http.StatusNotFound, "There is no such row in this round.")
			continue
		case row.Decision != "":
			no(http.StatusConflict, "This row is already decided.")
			continue
		case req.Decision != DecisionKeep && req.Decision != DecisionWithdraw && req.Decision != DecisionException:
			no(http.StatusBadRequest, "A decision is keep, withdraw or exception.")
			continue
		case len(req.Reason) > 500 || len(req.Control) > 500:
			no(http.StatusBadRequest, "A reason holds at most 500 characters.")
			continue
		case req.Decision == DecisionWithdraw && strings.TrimSpace(req.Reason) == "":
			no(http.StatusBadRequest, "Say why this access is withdrawn.")
			continue
		}
		seen[req.ItemID] = true
		onBehalf, why, err := s.authority(ctx, d, c, round, row, delegations, actor.Subject)
		if err != nil {
			return out, err
		}
		if why != "" {
			no(http.StatusForbidden, why)
			continue
		}
		decision := Decision{ItemID: req.ItemID, Decision: req.Decision, Reason: strings.TrimSpace(req.Reason), DecidedBy: actor.Subject, OnBehalfOf: onBehalf, KeyID: actor.TokenID}
		if req.Decision == DecisionException {
			if err := s.writable(); err != nil {
				return out, err
			}
			why, err := s.terms(ctx, d, row.Concerned, req.Accountable, req.Reason, req.Control, req.EndsAt)
			if err != nil {
				return out, err
			}
			if why != "" {
				no(http.StatusBadRequest, why)
				continue
			}
			decision.Exception = &ExceptionTerms{ExceptionID: uuid.NewSHA1(idSpace, []byte(commandID+"\x00"+req.ItemID)).String(),
				Accountable: req.Accountable, Control: strings.TrimSpace(req.Control), EndsAt: req.EndsAt.UTC()}
		}
		batch.Decisions = append(batch.Decisions, decision)
	}
	if len(batch.Decisions) == 0 {
		return out, refuseAs(out.Refused[0].status, "%s", out.Refused[0].Why)
	}
	// Somebody else may have decided a row meanwhile: the rows are locked and
	// read again in the transaction that records.
	err = record(ctx, s.Store, s.Log, tenantID, EventItemsDecided, func(ctx context.Context, tx pgx.Tx) (any, error) {
		ids := make([]string, 0, len(batch.Decisions))
		for _, dec := range batch.Decisions {
			ids = append(ids, dec.ItemID)
		}
		open, err := queryAll(ctx, tx, func(r pgx.Rows, id *string) error { return r.Scan(id) },
			`SELECT item_id FROM access_campaign_items WHERE tenant_id = $1 AND round_id = $2 AND item_id = ANY($3::uuid[]) AND decision = '' FOR UPDATE`,
			tenantID, roundID, ids)
		if err != nil {
			return nil, err
		}
		kept := batch.Decisions[:0]
		for _, dec := range batch.Decisions {
			if slices.Contains(open, dec.ItemID) {
				kept = append(kept, dec)
				out.Decided = append(out.Decided, dec.ItemID)
			} else {
				out.Refused = append(out.Refused, Refused{ItemID: dec.ItemID, Why: "This row is already decided."})
			}
		}
		if len(kept) == 0 {
			return nil, nil
		}
		batch.Decisions = kept
		return batch, nil
	})
	if err != nil {
		return out, err
	}
	for _, dec := range batch.Decisions {
		if dec.Decision == DecisionWithdraw {
			// What the reviewer may not take away stays, for somebody who may.
			if err := s.carryOut(ctx, tenantID, roundID, dec.ItemID, actor); err != nil {
				s.warn("an access withdrawal could not be carried out yet", err)
			}
		}
	}
	return out, nil
}

func (s *Service) warn(what string, err error) {
	if s.Logger != nil {
		s.Logger.Warn(what, slog.String("error", err.Error()))
	}
}

// carryOut takes away one withdrawn access with actor's rights and then checks
// that it is gone. What stays is recorded with the reason.
func (s *Service) carryOut(ctx context.Context, tenantID, roundID, itemID string, actor authz.Principal) error {
	_, err := s.Store.WithNHIReviewActClaim(ctx, tenantID, roundID, itemID, func(ctx context.Context) error {
		row, err := s.row(ctx, tenantID, roundID, itemID)
		if err != nil || row.Withdrawal == "" || row.Withdrawal == WithdrawalProven {
			return err
		}
		checked := WithdrawalChecked{RoundID: roundID, ItemID: itemID, State: WithdrawalProven, By: actor.Subject}
		gone, proof, err := s.api.AccessGone(ctx, tenantID, row.Ref)
		if err != nil {
			return err
		}
		detail := "found gone"
		if !gone {
			_, detail = s.api.WithdrawAccess(ctx, tenantID, actor, row.Ref, "access review: "+firstNonEmpty(row.Reason, "not approved"),
				"access-campaign:"+roundID+":"+itemID+":"+s.now().Format("2006010215"))
			if gone, proof, err = s.api.AccessGone(ctx, tenantID, row.Ref); err != nil {
				return err
			}
			if !gone {
				checked.State = WithdrawalOpen
			}
		} else {
			checked.By = ""
		}
		// The free review's words about when its own item closes say nothing here.
		detail, _, _ = strings.Cut(detail, "; the item closes")
		checked.Detail = detail + "; checked: " + proof
		if checked.State == row.Withdrawal && checked.Detail == row.Detail {
			return nil
		}
		if err := s.record(ctx, tenantID, EventWithdrawalChecked, checked); err != nil {
			return err
		}
		if checked.State == WithdrawalOpen && row.Withdrawal == WithdrawalDue {
			return s.tellStuck(ctx, tenantID, roundID, row, checked.Detail)
		}
		return nil
	})
	return err
}

// Retry carries out one withdrawal again with the caller's own rights.
func (s *Service) Retry(ctx context.Context, tenantID, roundID, itemID string, actor authz.Principal) error {
	row, err := s.row(ctx, tenantID, roundID, itemID)
	if err != nil {
		return err
	}
	if row.Withdrawal == "" {
		return refuseAs(http.StatusConflict, "This row has no withdrawal to carry out.")
	}
	return s.carryOut(ctx, tenantID, roundID, itemID, actor)
}

// Reassign gives waiting rows to another reviewer. Nobody moves a row about
// their own access, so nobody chooses who reviews them. Somebody takes a row
// themselves only when they could take that access away by hand.
func (s *Service) Reassign(ctx context.Context, tenantID, roundID string, by authz.Principal, reviewer, reason string, itemIDs []string) error {
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return err
	}
	actor := by.Subject
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil {
		return err
	}
	if round.State != roundOpen {
		return refuseAs(http.StatusConflict, "This round is not open.")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > 500 || len(itemIDs) == 0 || len(itemIDs) > maxItems {
		return refuse("Choose the rows and say why they move.")
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return err
	}
	rows, err := s.rows(ctx, tenantID, roundID)
	if err != nil {
		return err
	}
	found := 0
	for _, row := range rows {
		if !slices.Contains(itemIDs, row.ID) {
			continue
		}
		found++
		if row.Decision != "" {
			return refuseAs(http.StatusConflict, "%s is already decided.", row.Name)
		}
		own, err := d.independent(ctx, actor, row.Concerned)
		if err != nil {
			return err
		}
		if !own {
			return refuseAs(http.StatusForbidden, "%s is about your own access, so somebody else chooses its reviewer.", row.Name)
		}
		why, err := d.eligible(ctx, reviewer, row.Concerned)
		if err != nil {
			return err
		}
		if why != "" {
			return refuseAs(http.StatusUnprocessableEntity, "%s cannot review %s: %s.", reviewer, row.Name, why)
		}
		if self, err := d.samePerson(ctx, reviewer, actor); err != nil || self {
			if err != nil {
				return err
			}
			may, err := s.api.MayWithdraw(ctx, tenantID, by, row.Ref)
			if err != nil {
				return err
			}
			if may != "" {
				return refuseAs(http.StatusForbidden, "You cannot take %s yourself, because you could not take this access away by hand: %s. Give the row to somebody else.", row.Name, may)
			}
		}
	}
	if found != len(itemIDs) {
		return ErrNotFound
	}
	if err := s.record(ctx, tenantID, EventItemsReassigned, ItemsReassigned{RoundID: roundID, ItemIDs: itemIDs, Reviewer: reviewer,
		Rule: "moved by " + actor + ": " + reason}); err != nil {
		return err
	}
	return s.notices(ctx, tenantID, roundID)
}

// Delegate names who decides for a reviewer who is away. manages says whether
// the caller may do that for somebody else.
func (s *Service) Delegate(ctx context.Context, tenantID, id, actor string, manages bool, set DelegationSet) (Delegation, error) {
	none := Delegation{}
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return none, err
	}
	if err := s.writable(); err != nil {
		return none, err
	}
	set.DelegationID, set.CreatedBy = id, actor
	set.Reviewer, set.Delegate, set.Reason = firstNonEmpty(strings.TrimSpace(set.Reviewer), actor), strings.TrimSpace(set.Delegate), strings.TrimSpace(set.Reason)
	if set.From.IsZero() {
		set.From = s.now()
	}
	if set.Reviewer != actor && !manages {
		return none, refuseAs(http.StatusForbidden, "You can name a delegate for yourself. Naming one for somebody else needs the permission access:write.")
	}
	if set.Reason == "" || len(set.Reason) > 500 {
		return none, refuse("Say why the reviewer is away.")
	}
	if !set.Until.After(s.now()) || !set.Until.After(set.From) || set.Until.After(s.now().AddDate(1, 0, 0)) {
		return none, refuse("Set the end of the delegation in the future, at most one year ahead.")
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return none, err
	}
	why, err := d.eligible(ctx, set.Delegate, []string{set.Reviewer})
	if err != nil {
		return none, err
	}
	if why != "" {
		return none, refuseAs(http.StatusUnprocessableEntity, "%s cannot be the delegate: %s.", set.Delegate, why)
	}
	if set.Reviewer != actor {
		waiting, err := s.waiting(ctx, tenantID)
		if err != nil {
			return none, err
		}
		for _, row := range waiting {
			independent, err := d.independent(ctx, actor, row.Concerned)
			if err != nil {
				return none, err
			}
			if row.Reviewer == set.Reviewer && !independent {
				return none, refuseAs(http.StatusForbidden, "%s decides about your own access, so somebody else chooses their delegate.", set.Reviewer)
			}
		}
	}
	set.From, set.Until = set.From.UTC(), set.Until.UTC()
	if err := s.record(ctx, tenantID, EventDelegationSet, set); err != nil {
		return none, err
	}
	return s.delegation(ctx, tenantID, id)
}

func (s *Service) delegation(ctx context.Context, tenantID, id string) (Delegation, error) {
	all, err := s.delegations(ctx, tenantID)
	for _, d := range all {
		if d.ID == id {
			return d, nil
		}
	}
	return Delegation{}, errors.Join(err, ErrNotFound)
}

// EndDelegation ends a delegation at once. It needs no license.
func (s *Service) EndDelegation(ctx context.Context, tenantID, id, actor string, manages bool) (Delegation, error) {
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return Delegation{}, err
	}
	d, err := s.delegation(ctx, tenantID, id)
	if err != nil || d.EndedAt != nil {
		return d, err
	}
	if d.Reviewer != actor && d.Delegate != actor && !manages {
		return Delegation{}, refuseAs(http.StatusForbidden, "This delegation is somebody else's.")
	}
	if err := s.record(ctx, tenantID, EventDelegationEnded, DelegationRef{DelegationID: id}); err != nil {
		return Delegation{}, err
	}
	return s.delegation(ctx, tenantID, id)
}

// ExceptionAnswer renews or ends an exception.
type ExceptionAnswer struct {
	Answer      string     `json:"answer"`
	Reason      string     `json:"reason"`
	Accountable string     `json:"accountable,omitempty"`
	Control     string     `json:"control,omitempty"`
	EndsAt      *time.Time `json:"ends_at,omitempty"`
}

// Answer renews an exception with a new end, or ends it so that the access goes.
func (s *Service) Answer(ctx context.Context, tenantID, id string, actor authz.Principal, manages bool, a ExceptionAnswer) (Exception, error) {
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return Exception{}, err
	}
	x, err := s.exception(ctx, tenantID, id)
	if err != nil {
		return x, err
	}
	if x.EndedAt != nil {
		return x, refuseAs(http.StatusConflict, "This exception has ended.")
	}
	row, err := s.row(ctx, tenantID, x.RoundID, x.ItemID)
	if err != nil {
		return x, err
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return x, err
	}
	independent, err := d.independent(ctx, actor.Subject, row.Concerned)
	if err != nil {
		return x, err
	}
	if !independent {
		return x, refuseAs(http.StatusForbidden, "This exception is about your own access, so somebody else answers it.")
	}
	decider := manages || authz.SameApprovalPrincipal(actor.Subject, x.GrantedBy)
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return x, err
	}
	for _, del := range delegations {
		if decider || !del.Active(s.now()) || del.Reviewer != x.GrantedBy || del.Delegate != actor.Subject {
			continue
		}
		if decider, err = d.independent(ctx, del.CreatedBy, row.Concerned); err != nil {
			return x, err
		}
	}
	reason := strings.TrimSpace(a.Reason)
	if reason == "" || len(reason) > 500 {
		return x, refuse("Say why.")
	}
	switch a.Answer {
	case "end":
		if !decider && !authz.SameApprovalPrincipal(actor.Subject, x.Accountable) {
			return x, refuseAs(http.StatusForbidden, "Only who granted this exception, who answers for it, or an administrator ends it.")
		}
		if err := s.record(ctx, tenantID, EventExceptionEnded, ExceptionRef{ExceptionID: id, Reason: "ended by " + actor.Subject + ": " + reason, By: actor.Subject, KeyID: actor.TokenID}); err != nil {
			return x, err
		}
		if err := s.carryOut(ctx, tenantID, x.RoundID, x.ItemID, actor); err != nil {
			s.warn("an access withdrawal could not be carried out yet", err)
		}
	case "renew":
		if err := s.writable(); err != nil {
			return x, err
		}
		if !decider {
			return x, refuseAs(http.StatusForbidden, "Only who granted this exception or an administrator renews it.")
		}
		accountable, control := firstNonEmpty(a.Accountable, x.Accountable), firstNonEmpty(strings.TrimSpace(a.Control), x.Control)
		why, err := s.terms(ctx, d, row.Concerned, accountable, reason, control, a.EndsAt)
		if err != nil {
			return x, err
		}
		if why != "" {
			return x, refuse("%s", why)
		}
		if err := s.record(ctx, tenantID, EventExceptionRenewed, ExceptionRenewed{ExceptionID: id, Accountable: accountable, Reason: reason,
			Control: control, EndsAt: a.EndsAt.UTC(), GrantedBy: actor.Subject, KeyID: actor.TokenID}); err != nil {
			return x, err
		}
	default:
		return x, refuse("The answer is renew or end.")
	}
	return s.exception(ctx, tenantID, id)
}

// fullWindow reports whether the round stayed open for as long as its review
// says. Silence in a shorter round withdraws nothing.
func (s *Service) fullWindow(round Round, def Definition) bool {
	// The start is the recorded time, a moment after the end was computed from it.
	return !s.now().Before(round.StartedAt.AddDate(0, 0, def.WindowDays).Add(-time.Minute))
}

// Close ends a round and applies what happens to the rows nobody decided. By
// silence nothing is withdrawn from a row that had no independent reviewer, in a
// round that ended before its window, or from an account for emergencies.
func (s *Service) Close(ctx context.Context, tenantID, roundID, by string) error {
	if err := authz.MayDecide(ctx, tenantID); err != nil {
		return err
	}
	_, err := s.Store.WithNHIReviewActClaim(ctx, tenantID, roundID, "close", func(ctx context.Context) error {
		round, err := s.round(ctx, tenantID, roundID)
		if err != nil || round.State == roundClosed {
			return err
		}
		if round.State != roundOpen {
			return refuseAs(http.StatusConflict, "This round is still being listed. Try again in a moment.")
		}
		c, err := s.campaign(ctx, tenantID, round.CampaignID)
		if err != nil {
			return err
		}
		if c.Definition.Undecided == UndecidedWithdraw && s.fullWindow(round, c.Definition) {
			rows, err := s.rows(ctx, tenantID, roundID)
			if err != nil {
				return err
			}
			batch := ItemsDecided{RoundID: roundID}
			for _, row := range rows {
				if row.Decision == "" && row.Reviewer != "" && !emergencyAccount(row.Ref) {
					batch.Decisions = append(batch.Decisions, Decision{ItemID: row.ID, Decision: DecisionWithdraw, ByDefault: true,
						Reason: "nobody decided before the round ended"})
				}
			}
			for len(batch.Decisions) > 0 {
				n := min(chunkItems*2, len(batch.Decisions))
				if err := s.record(ctx, tenantID, EventItemsDecided, ItemsDecided{RoundID: roundID, Decisions: batch.Decisions[:n]}); err != nil {
					return err
				}
				batch.Decisions = batch.Decisions[n:]
			}
		}
		return s.record(ctx, tenantID, EventRoundClosed, RoundClosed{RoundID: roundID, By: by})
	})
	return err
}

// emergencyAccount reports whether a row is an account kept for emergencies.
func emergencyAccount(ref string) bool { return strings.HasPrefix(ref, "pam-account:breakglass/") }

// keptBySilence counts the rows of an ended round that silence would have
// withdrawn and did not.
func keptBySilence(round Round, def Definition, rows []Row) (kept int) {
	if round.State != roundClosed || def.Undecided != UndecidedWithdraw {
		return 0
	}
	for _, row := range rows {
		if row.Decision == "" && row.Reviewer != "" {
			kept++
		}
	}
	return kept
}
