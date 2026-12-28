// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/privacy"
)

const (
	workerInterval = 15 * time.Second
	passTimeout    = 5 * time.Minute
	// retryOpen is how long the worker waits before it tries again to take away
	// access that stayed.
	retryOpen = 15 * time.Minute
	namedRows = 10
)

// Worker starts rounds when they are due, asks, reminds and escalates, ends
// rounds and exceptions, and carries out what is withdrawn. It runs on the
// leader, one organization at a time.
type Worker struct {
	mu      sync.Mutex
	service *Service
}

// Use hands the worker its service.
func (w *Worker) Use(s *Service) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.service = s
}

// Name implements server.BackgroundWorker.
func (w *Worker) Name() string { return "access_campaigns" }

// Run works until ctx ends.
func (w *Worker) Run(ctx context.Context) error {
	ticker := time.NewTicker(workerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		w.mu.Lock()
		s := w.service
		w.mu.Unlock()
		if s == nil || !s.attached() {
			continue
		}
		tenants, err := s.Store.ListTenants(ctx)
		if err != nil {
			s.warn("access reviews could not list organizations", err)
			continue
		}
		for _, t := range tenants {
			pass, cancel := context.WithTimeout(ctx, passTimeout)
			if err := s.Tick(pass, t.TenantID); err != nil && ctx.Err() == nil {
				s.warn("access reviews could not finish a pass", err)
			}
			cancel()
		}
	}
}

// Tick does everything that is due for one organization. Each step may run again
// after a stop in the middle.
func (s *Service) Tick(ctx context.Context, tenantID string) error {
	var failures []error
	note := func(err error) {
		if err != nil {
			failures = append(failures, err)
		}
	}
	rounds, err := s.unfinishedRounds(ctx, tenantID)
	if err != nil {
		return err
	}
	for _, r := range rounds {
		switch {
		case r.State == roundCollecting:
			note(s.open(ctx, tenantID, r.ID))
		case !s.now().Before(r.EndsAt):
			note(s.Close(ctx, tenantID, r.ID, ""))
		default:
			note(s.notices(ctx, tenantID, r.ID))
		}
	}
	// A lapsed license finishes what is open and starts nothing.
	if !s.lapsed() {
		campaigns, err := s.campaigns(ctx, tenantID)
		note(err)
		for _, c := range campaigns {
			if c.StoppedAt != nil || c.NextStart == nil || c.NextStart.After(s.now()) {
				continue
			}
			previous, err := s.rounds(ctx, tenantID, c.ID)
			if err != nil {
				note(err)
				continue
			}
			if len(previous) == 0 || previous[0].State == roundClosed {
				_, err := s.Start(ctx, tenantID, c.ID, nil)
				note(err)
			}
		}
	}
	note(s.exceptionsDue(ctx, tenantID))
	note(s.withdrawalsDue(ctx, tenantID))
	return errors.Join(failures...)
}

// withdrawalsDue carries out what waits, with the rights of whoever decided it.
func (s *Service) withdrawalsDue(ctx context.Context, tenantID string) error {
	rows, err := s.pendingWithdrawals(ctx, tenantID)
	if err != nil {
		return err
	}
	var failures []error
	for _, row := range rows {
		// What stayed is tried again now and then; what somebody else took away
		// meanwhile is recorded at once.
		if row.Withdrawal == WithdrawalOpen && !s.mayRetry(row) && !s.foundGone(ctx, tenantID, row.Ref) {
			continue
		}
		actor, err := s.actorFor(ctx, tenantID, row)
		if err == nil {
			err = s.carryOut(ctx, tenantID, row.RoundID, row.ID, actor)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// actorFor is whose rights a withdrawal runs with, as they are now: of whoever
// decided the row, of whoever ended or last granted its exception, or, when
// nobody decided it, of whoever set up the review; in each case no more than the
// access key that they used holds now. Without any of these only the check runs.
func (s *Service) actorFor(ctx context.Context, tenantID string, row Row) (authz.Principal, error) {
	subject, key := row.DecidedBy, row.DecidedKey
	switch {
	case row.ExceptionID != "":
		x, err := s.exception(ctx, tenantID, row.ExceptionID)
		if err != nil {
			return authz.Principal{}, err
		}
		if subject, key = x.GrantedBy, x.GrantedKey; x.EndedBy != "" {
			subject, key = x.EndedBy, x.EndedKey
		}
	case row.ByDefault:
		round, err := s.round(ctx, tenantID, row.RoundID)
		if err != nil {
			return authz.Principal{}, err
		}
		c, err := s.campaign(ctx, tenantID, round.CampaignID)
		if err != nil {
			return authz.Principal{}, err
		}
		subject, key = c.RequestedBy, c.RequestedKey
	}
	actor, ok, err := s.api.ActorPrincipal(ctx, tenantID, subject, key)
	if err != nil || !ok {
		return authz.Principal{TenantID: tenantID}, err
	}
	return actor, nil
}

// mayRetry reports whether enough time passed since a withdrawal was last tried,
// and notes the try.
func (s *Service) mayRetry(row Row) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	last, ok := s.tried[row.RoundID+row.ID]
	if !ok && row.CheckedAt != nil {
		last = *row.CheckedAt
	}
	if s.now().Sub(last) < retryOpen {
		return false
	}
	if s.tried == nil {
		s.tried = map[string]time.Time{}
	}
	s.tried[row.RoundID+row.ID] = s.now()
	return true
}

func (s *Service) foundGone(ctx context.Context, tenantID, ref string) bool {
	gone, _, err := s.api.AccessGone(ctx, tenantID, ref)
	return err == nil && gone
}

// exceptionsDue asks again before an exception ends and ends it when nobody
// renewed it.
func (s *Service) exceptionsDue(ctx context.Context, tenantID string) error {
	exceptions, err := s.exceptions(ctx, tenantID)
	if err != nil {
		return err
	}
	var failures []error
	now := s.now()
	for _, x := range exceptions {
		switch {
		case x.EndedAt != nil:
		case !now.Before(x.EndsAt):
			failures = append(failures, s.record(ctx, tenantID, EventExceptionEnded,
				ExceptionRef{ExceptionID: x.ID, Reason: "ran out on " + day(x.EndsAt) + " and was not renewed"}))
		case x.AskedAt == nil && !now.Before(x.EndsAt.Add(-exceptionAskAhead)):
			d, err := s.directory(ctx, tenantID)
			if err != nil {
				return err
			}
			detail := fmt.Sprintf("The exception for %s ends on %s. Renew it with a new end, or end it now. If nobody answers, the access is withdrawn on that day. Reason given: %s",
				x.Name, day(x.EndsAt), x.Reason)
			for _, to := range []string{x.GrantedBy, x.Accountable} {
				if err := s.send(ctx, d, to, fmt.Sprintf("access-campaign:exception:%s:%d:%s", x.ID, x.EndsAt.Unix(), privacy.SubjectRef(tenantID, to)), x.Name, detail); err != nil {
					failures = append(failures, err)
				}
			}
			failures = append(failures, s.record(ctx, tenantID, EventExceptionAsked, ExceptionRef{ExceptionID: x.ID}))
		}
	}
	return errors.Join(failures...)
}

// tellStuck asks somebody who may to take away what a withdrawal left: the
// person who set up the review and the person it escalates to.
func (s *Service) tellStuck(ctx context.Context, tenantID, roundID string, row Row, detail string) error {
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil {
		return err
	}
	c, err := s.campaign(ctx, tenantID, round.CampaignID)
	if err != nil {
		return err
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return err
	}
	text := fmt.Sprintf("%q decided to withdraw %s, and it is still there: %s. Open Recurring access reviews; somebody who may take it away uses \"Take away with my rights\".",
		c.Definition.Name, row.Name, detail)
	to := []string{c.RequestedBy}
	if c.Definition.EscalateTo != c.RequestedBy {
		to = append(to, c.Definition.EscalateTo)
	}
	for _, person := range to {
		key := "access-campaign:stuck:" + roundID + ":" + row.ID + ":" + privacy.SubjectRef(tenantID, person)
		if err := s.send(ctx, d, person, key, c.Definition.Name, text); err != nil {
			return err
		}
	}
	return nil
}

// send queues one message to one person. A person without a mail address is
// skipped; the round says so.
func (s *Service) send(ctx context.Context, d *directory, to, key, subject, detail string) error {
	m, ok := d.members[to]
	if !ok || m.Status != "active" || m.Email == "" || s.Outbox == nil {
		return nil
	}
	ref := privacy.SubjectRef(d.tenant, to)
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindAccessReviewWaiting, TenantID: d.tenant, OperationID: key, Subject: subject,
		Detail: detail, Severity: notify.AlertSeverityWarning,
		Recipient: &notify.AlertRecipient{Kind: "reviewer", Subject: ref, DisplayName: m.DisplayName, Email: m.Email}})
	if err != nil {
		return err
	}
	return s.Store.WithTenant(ctx, d.tenant, func(tx pgx.Tx) error {
		_, err := s.Outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: d.tenant, Destination: notify.DestinationAccessReview,
			IdempotencyKey: key, EffectLane: notify.DestinationAccessReview + ":" + ref, Payload: payload})
		return err
	})
}

// tellDelegate asks a new delegate at once about what waits in open rounds. The
// worker repeats it when this fails.
func (s *Service) tellDelegate(ctx context.Context, tenantID string) error {
	rounds, err := s.unfinishedRounds(ctx, tenantID)
	for _, r := range rounds {
		err = errors.Join(err, s.notices(ctx, tenantID, r.ID))
	}
	return err
}

// standIn is who is asked for a reviewer now: their delegate while they are away.
func (s *Service) standIn(reviewer string, delegations []Delegation) string {
	for _, d := range delegations {
		if d.Reviewer == reviewer && d.Active(s.now()) {
			return d.Delegate
		}
	}
	return reviewer
}

// notices sends each reviewer one message with everything that waits for them,
// reminds them before the end and tells the escalation contact what still waits.
func (s *Service) notices(ctx context.Context, tenantID, roundID string) error {
	round, err := s.round(ctx, tenantID, roundID)
	if err != nil || round.State != roundOpen {
		return err
	}
	c, err := s.campaign(ctx, tenantID, round.CampaignID)
	if err != nil {
		return err
	}
	rows, err := s.rows(ctx, tenantID, roundID)
	if err != nil {
		return err
	}
	delegations, err := s.delegations(ctx, tenantID)
	if err != nil {
		return err
	}
	waiting := map[string][]Row{}
	unassigned := 0
	for _, r := range rows {
		switch {
		case r.Decision != "":
		case r.Reviewer == "":
			unassigned++
		default:
			to := s.standIn(r.Reviewer, delegations)
			waiting[to] = append(waiting[to], r)
		}
	}
	d, err := s.directory(ctx, tenantID)
	if err != nil {
		return err
	}
	now := s.now()
	due := func(days int) bool { return !now.Before(round.EndsAt.AddDate(0, 0, -days)) }
	reviewers := make([]string, 0, len(waiting))
	for to := range waiting {
		reviewers = append(reviewers, to)
	}
	sort.Strings(reviewers)
	once := func(kind, key, to, detail string) error {
		if slices.Contains(round.Notices, key) {
			return nil
		}
		if err := s.send(ctx, d, to, key, c.Definition.Name, detail); err != nil {
			return err
		}
		return s.record(ctx, tenantID, EventNoticeSent, NoticeSent{RoundID: roundID, Kind: kind, Key: key})
	}
	for _, to := range reviewers {
		list := waiting[to]
		names, newest := []string{}, int64(0)
		for i, r := range list {
			newest = max(newest, r.AssignedSequence)
			if i < namedRows {
				names = append(names, r.Name)
			}
		}
		if more := len(list) - len(names); more > 0 {
			names = append(names, fmt.Sprintf("and %d more", more))
		}
		rowsWord := "rows"
		if len(list) == 1 {
			rowsWord = "row"
		}
		detail := fmt.Sprintf("%q waits for your decision on %d %s until %s. Open Recurring access reviews in the console and decide: keep, withdraw or an exception. The rows: %s.",
			c.Definition.Name, len(list), rowsWord, notify.TimeText(round.EndsAt), strings.Join(names, "; "))
		ref := privacy.SubjectRef(tenantID, to)
		if err := once("ask", fmt.Sprintf("access-campaign:ask:%s:%s:%d", roundID, ref, newest), to, detail); err != nil {
			return err
		}
		if c.Definition.RemindDays > 0 && due(c.Definition.RemindDays) {
			if err := once(noticeReminder, "access-campaign:remind:"+roundID+":"+ref, to, "Reminder: "+detail); err != nil {
				return err
			}
		}
	}
	if c.Definition.EscalateDays > 0 && due(c.Definition.EscalateDays) && (len(reviewers) > 0 || unassigned > 0) && round.EscalatedAt == nil {
		parts := []string{}
		for _, to := range reviewers {
			parts = append(parts, fmt.Sprintf("%s: %d rows", to, len(waiting[to])))
		}
		if unassigned > 0 {
			parts = append(parts, fmt.Sprintf("no reviewer: %d rows", unassigned))
		}
		detail := fmt.Sprintf("%q still has undecided rows and ends %s. You may decide rows that are not about your own access, or give them to another reviewer. Waiting: %s.",
			c.Definition.Name, notify.TimeText(round.EndsAt), strings.Join(parts, "; "))
		return once(noticeEscalation, "access-campaign:escalate:"+roundID, c.Definition.EscalateTo, detail)
	}
	return nil
}
