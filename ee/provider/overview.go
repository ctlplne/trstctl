// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/license"
)

// overviewReaders bounds how many customers are read at the same time.
const overviewReaders = 8

// The states of a customer in the overview.
const (
	OverviewAttention      = "attention"
	OverviewHealthy        = "healthy"
	OverviewNoCertificates = "no_certificates"
	// OverviewNotShared is a customer whose own permissions refuse reads.
	OverviewNotShared = "not_shared"
	// OverviewUnavailable is a customer whose numbers could not be read.
	OverviewUnavailable = "unavailable"
	// OverviewLeaving is a customer that is being offboarded.
	OverviewLeaving = "leaving"
)

// ConditionReader reads what is wrong in one customer's tenant.
type ConditionReader interface {
	CustomerCondition(ctx context.Context, tenantID string, now time.Time) (api.TenantCondition, error)
	// ErasureWaiting names the step on which the customer's erasure waits, or
	// nothing when none does.
	ErasureWaiting(ctx context.Context, tenantID string) (string, error)
}

// ErasureWaiting reads the step on which a refused erasure waits to be tried again.
func (p *PGStore) ErasureWaiting(ctx context.Context, tenantID string) (string, error) {
	held, _, err := p.store.TenantErasureHeld(ctx, tenantID)
	return held.Step, err
}

// CustomerCondition reads the customer's condition under its own row-level
// security, with the functions behind the customer's own Home.
func (p *PGStore) CustomerCondition(ctx context.Context, tenantID string, now time.Time) (api.TenantCondition, error) {
	return api.ReadTenantCondition(ctx, p.store, tenantID, now, p.agentHeartbeat)
}

// WithAgentHeartbeat sets the interval after which an agent counts as off; zero
// keeps the default of the control plane.
func (p *PGStore) WithAgentHeartbeat(interval time.Duration) *PGStore {
	if p != nil {
		p.agentHeartbeat = interval
	}
	return p
}

// CustomerOverview is one customer's line of the overview. Condition is absent
// when the customer does not share it or it could not be read.
type CustomerOverview struct {
	TenantID  string               `json:"tenant_id"`
	Slug      string               `json:"slug"`
	Name      string               `json:"name"`
	Status    TenantStatus         `json:"status"`
	State     string               `json:"state"`
	Condition *api.TenantCondition `json:"condition,omitempty"`
	// WaitingStep is the step of the offboarding that waits and is tried again.
	WaitingStep string `json:"waiting_step,omitempty"`
	// NamesRequested counts the DNS names the customer asked for.
	NamesRequested int `json:"names_requested,omitempty"`
}

// OverviewQuery filters and orders the overview.
type OverviewQuery struct {
	// Text keeps customers whose name or slug contains it.
	Text  string
	State string
	// Sort is "worst" (the default), "name" or "contact".
	Sort string
}

func (q OverviewQuery) validate() error {
	if !slices.Contains([]string{"", "worst", "name", "contact"}, q.Sort) {
		return operatorInput(errors.New("provider: sort must be worst, name or contact"))
	}
	if !slices.Contains([]string{"", OverviewAttention, OverviewHealthy, OverviewNoCertificates, OverviewNotShared, OverviewUnavailable, OverviewLeaving}, q.State) {
		return operatorInput(errors.New("provider: state must be attention, healthy, no_certificates, not_shared, unavailable or leaving"))
	}
	return nil
}

// Overview reads every customer that the operator may read.
func (s *Service) Overview(ctx context.Context, actor Operator, query OverviewQuery) ([]CustomerOverview, error) {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return nil, ErrUnlicensed
	}
	if err := query.validate(); err != nil {
		return nil, err
	}
	reader, ok := s.store.(ConditionReader)
	if !ok {
		return nil, fmt.Errorf("%w: customer conditions are not attached on this deployment", ErrForbidden)
	}
	tenants, err := s.ListTenants(ctx, actor)
	if err != nil {
		return nil, err
	}
	lines := make([]*CustomerOverview, len(tenants))
	slots := make(chan struct{}, overviewReaders)
	var wg sync.WaitGroup
	for i, tenant := range tenants {
		if s.authorizeDelegation(ctx, actor, tenant.ID, OpRead) != nil {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			lines[i] = s.overviewLine(ctx, reader, actor, tenant)
		}()
	}
	wg.Wait()
	out := make([]CustomerOverview, 0, len(lines))
	text := strings.ToLower(strings.TrimSpace(query.Text))
	for _, line := range lines {
		if line == nil || (query.State != "" && line.State != query.State) ||
			(text != "" && !strings.Contains(strings.ToLower(line.Name), text) && !strings.Contains(strings.ToLower(line.Slug), text)) {
			continue
		}
		out = append(out, *line)
	}
	sortOverview(out, query.Sort)
	return out, nil
}

func (s *Service) overviewLine(ctx context.Context, reader ConditionReader, actor Operator, tenant Tenant) *CustomerOverview {
	line := &CustomerOverview{TenantID: tenant.ID, Slug: tenant.Slug, Name: tenant.Name, Status: tenant.Status}
	if tenant.Status == TenantOffboarding || tenant.Status == TenantOffboardFailed {
		line.State = OverviewLeaving
		step, err := reader.ErasureWaiting(ctx, tenant.ID)
		if err != nil {
			line.State = OverviewUnavailable
		}
		line.WaitingStep = step
		return line
	}
	if s.checkCustomerPermission(ctx, actor, tenant.ID, ClassRead, false) != nil {
		line.State = OverviewNotShared
		return line
	}
	condition, err := reader.CustomerCondition(ctx, tenant.ID, s.clock().UTC())
	// A read that cannot be written to the customer's own history is not shown.
	if err != nil || s.noteTenantRead(ctx, actor, tenant.ID, "overview") != nil {
		line.State = OverviewUnavailable
		return line
	}
	line.Condition = &condition
	if s.names != nil {
		waiting, _, err := s.names.Requests(ctx, tenant.ID)
		if err != nil {
			line.State = OverviewUnavailable
			return line
		}
		line.NamesRequested = len(waiting)
	}
	switch {
	case condition.Severity() > 0 || line.NamesRequested > 0:
		line.State = OverviewAttention
	case condition.Certificates == 0:
		line.State = OverviewNoCertificates
	default:
		line.State = OverviewHealthy
	}
	return line
}

// overviewRank puts the worst first: what is wrong by severity, then what cannot
// be known, then what is fine.
func overviewRank(line CustomerOverview) int {
	switch line.State {
	case OverviewAttention:
		return 10 + line.Condition.Severity()
	case OverviewLeaving:
		if line.WaitingStep != "" {
			return 20
		}
		return 4
	case OverviewUnavailable:
		return 3
	case OverviewNotShared:
		return 2
	case OverviewNoCertificates:
		return 1
	}
	return 0
}

func sortOverview(lines []CustomerOverview, by string) {
	contact := func(line CustomerOverview) time.Time {
		if line.Condition == nil || line.Condition.LastContact == nil {
			return time.Time{}
		}
		return *line.Condition.LastContact
	}
	slices.SortStableFunc(lines, func(a, b CustomerOverview) int {
		switch by {
		case "name":
		case "contact": // the longest silent first
			if order := contact(a).Compare(contact(b)); order != 0 {
				return order
			}
		default:
			if order := overviewRank(b) - overviewRank(a); order != 0 {
				return order
			}
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
}

var overviewColumns = []string{"customer", "slug", "service", "state", "certificates", "ended", "ending_7_days", "ending_30_days",
	"sites_serving_ended", "revocation_lists_failed", "renewals_failed", "renewals_waiting", "agents_off", "approvals_waiting", "names_requested", "last_contact", "waiting_step"}

// writeOverviewCSV writes the lines for a spreadsheet. A cell that a
// spreadsheet would read as a formula starts with an apostrophe.
func writeOverviewCSV(w io.Writer, lines []CustomerOverview) error {
	out := csv.NewWriter(w)
	text := func(value string) string {
		if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
			return "'" + value
		}
		return value
	}
	if err := out.Write(overviewColumns); err != nil {
		return err
	}
	for _, line := range lines {
		row := []string{text(line.Name), text(line.Slug), string(line.Status), line.State}
		if c := line.Condition; c != nil {
			for _, n := range []int{c.Certificates, c.CertificatesEnded, c.Ending7Days, c.Ending30Days, c.SitesServingEnded, c.RevocationListsFailed,
				c.RenewalsFailed, c.RenewalsWaiting, c.AgentsOff, c.ApprovalsWaiting, line.NamesRequested} {
				row = append(row, strconv.Itoa(n))
			}
			last := ""
			if c.LastContact != nil {
				last = c.LastContact.UTC().Format(time.RFC3339)
			}
			row = append(row, last)
		}
		for len(row) < len(overviewColumns)-1 {
			row = append(row, "")
		}
		row = append(row, text(line.WaitingStep))
		if err := out.Write(row); err != nil {
			return err
		}
	}
	out.Flush()
	return out.Error()
}
