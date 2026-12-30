// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	corestore "trstctl.com/trstctl/internal/store"
)

// MSP-2: each customer's company in each billing or PSA system the deployment
// pushes usage to. The deployment config names the targets
// (provider.billing_sync.targets); a Provider operator maps a delegated
// customer to its company in a target, recorded as an immutable authority
// event and projected into provider_billing_companies. A customer's closed,
// signed usage periods go only to the company its own mapping names, and one
// company in one target belongs to one customer.

const (
	EventTenantBillingCompanySet     = "provider.tenant.billing_company.set"
	EventTenantBillingCompanyCleared = "provider.tenant.billing_company.cleared"
)

var (
	// ErrBillingCompanyConflict refuses mapping a company that another
	// customer already holds in the same target: that customer's counts and
	// this one's would reach the same company.
	ErrBillingCompanyConflict = errors.New("provider: this company is already mapped to another customer in this billing target")
	// ErrBillingTargetUnknown refuses a target the deployment does not
	// configure.
	ErrBillingTargetUnknown = errors.New("provider: no billing target with this ID is configured on this deployment")
)

// maxExternalCompanyID bounds a target's company identifier.
const maxExternalCompanyID = 128

// BillingTarget is one configured billing system, as the plane describes it
// (never its endpoint or credentials).
type BillingTarget struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Type    string `json:"type"`
	Cadence string `json:"cadence"`
	// Tickets says the target opens service tickets for customers' alerts
	// (MSP-3).
	Tickets bool `json:"tickets,omitempty"`
	// RMM says the target runs the agent through an RMM (MSP-9).
	RMM bool `json:"rmm,omitempty"`
	// Documentation says the target keeps each customer's certificate
	// inventory in a documentation record (MSP-14).
	Documentation bool `json:"documentation,omitempty"`
}

// BillingCompany is one customer's company in one billing target.
type BillingCompany struct {
	TenantID          string    `json:"tenant_id"`
	TargetID          string    `json:"target_id"`
	ExternalCompanyID string    `json:"external_company_id,omitempty"`
	MappedBy          string    `json:"mapped_by,omitempty"`
	MappedAt          time.Time `json:"mapped_at,omitzero"`
}

// BillingCompanyStore reads the projected mappings and fences a mapping
// change with the Provider authority projection, so the check that no other
// customer holds a company and the event that maps it cannot interleave with
// another mapping.
type BillingCompanyStore interface {
	BillingCompanies(ctx context.Context, customerID string) ([]BillingCompany, error)
	// BillingCompanyOwner returns a customer other than exceptTenantID that
	// holds the company in the target, matched without regard to letter
	// case, or "" when no other customer does.
	BillingCompanyOwner(ctx context.Context, targetID, externalCompanyID, exceptTenantID string) (string, error)
	WithMappingFence(ctx context.Context, fn func(context.Context) error) error
}

// PGBillingCompanyStore reads provider_billing_companies.
type PGBillingCompanyStore struct{ store *corestore.Store }

// NewPGBillingCompanyStore returns the durable mapping store, or nil.
func NewPGBillingCompanyStore(store *corestore.Store) *PGBillingCompanyStore {
	if store == nil {
		return nil
	}
	return &PGBillingCompanyStore{store: store}
}

// BillingCompanies lists one customer's mappings under its own tenant.
func (p *PGBillingCompanyStore) BillingCompanies(ctx context.Context, customerID string) ([]BillingCompany, error) {
	if p == nil || p.store == nil || strings.TrimSpace(customerID) == "" {
		return nil, errors.New("provider: durable billing company store or customer is unavailable")
	}
	out := []BillingCompany{}
	err := p.store.WithTenant(ctx, customerID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT tenant_id::text, target_id, external_company_id, mapped_by, mapped_at
			FROM provider_billing_companies WHERE tenant_id = $1 ORDER BY target_id`, customerID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c BillingCompany
			if err := rows.Scan(&c.TenantID, &c.TargetID, &c.ExternalCompanyID, &c.MappedBy, &c.MappedAt); err != nil {
				return err
			}
			c.MappedAt = c.MappedAt.UTC()
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, err
}

// BillingCompanyOwner names the customer that holds a company in a target,
// or "" when none does.
func (p *PGBillingCompanyStore) BillingCompanyOwner(ctx context.Context, targetID, externalCompanyID, exceptTenantID string) (string, error) {
	if p == nil || p.store == nil {
		return "", errors.New("provider: durable billing company store is unavailable")
	}
	var owner string
	//trstctl:system-query — the one-company-one-customer check must see every customer's mapping; it reads only the owning tenant ID.
	// Connectors treat an organization identifier without regard to letter
	// case (a Datto site UID is lower-cased before use), so two spellings of
	// one identifier are one company here too (C0223).
	err := p.store.SystemPool().QueryRow(ctx, `SELECT tenant_id::text FROM provider_billing_companies
		WHERE target_id = $1 AND lower(external_company_id) = lower($2) AND tenant_id::text <> $3
		LIMIT 1`, targetID, externalCompanyID, exceptTenantID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return owner, err
}

// WithMappingFence runs fn inside the Provider authority fence; the event
// append inside it re-enters the same fence.
func (p *PGBillingCompanyStore) WithMappingFence(ctx context.Context, fn func(context.Context) error) error {
	if p == nil || p.store == nil {
		return errors.New("provider: durable billing company store is unavailable")
	}
	return withAuthorityFence(ctx, p.store, fn)
}

// normalizeExternalCompanyID trims a company identifier and refuses an empty,
// over-long or control-character one.
func normalizeExternalCompanyID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" || len(id) > maxExternalCompanyID {
		return "", operatorInput(fmt.Errorf("provider: external_company_id must be 1-%d characters", maxExternalCompanyID))
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return "", operatorInput(errors.New("provider: external_company_id must not contain control characters"))
		}
	}
	return id, nil
}

func (s *Service) billingTarget(id string) (BillingTarget, bool) {
	for _, t := range s.billingTargets {
		if t.ID == id {
			return t, true
		}
	}
	return BillingTarget{}, false
}

// BillingTargets lists the configured targets, sorted by ID.
func (s *Service) BillingTargets() []BillingTarget {
	out := append([]BillingTarget{}, s.billingTargets...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Service) requireBillingCompanies() error {
	if s.billingCompanies == nil || s.mutations == nil {
		return fmt.Errorf("%w: no durable billing company store is attached on this deployment", ErrForbidden)
	}
	return nil
}

// SetTenantBillingCompany maps a delegated customer to its company in one
// configured billing target. Mapping the same company again is a no-op
// replay; mapping a company another customer holds is refused.
//
// Nothing in a target proves which customer an organization belongs to, and
// the binding decides whose devices the customer's operators list and run
// agent scripts on and whose company receives its usage and tickets. So a
// binding is not taken on the word of an operator delegated one customer: it
// needs operators:admin as well (C0223).
func (s *Service) SetTenantBillingCompany(ctx context.Context, actor Operator, customerID, targetID, externalCompanyID string) error {
	if err := s.requirePermission(ctx, actor, PermBillingWrite); err != nil {
		return err
	}
	if err := s.requirePermission(ctx, actor, PermOperatorsAdmin); err != nil {
		return err
	}
	if err := s.authorize(ctx, actor, customerID, OpProvision, ClassExport); err != nil {
		return err
	}
	if _, ok := s.billingTarget(targetID); !ok {
		return ErrBillingTargetUnknown
	}
	company, err := normalizeExternalCompanyID(externalCompanyID)
	if err != nil {
		return err
	}
	if err := s.requireBillingCompanies(); err != nil {
		return err
	}
	now := s.clock()
	return s.billingCompanies.WithMappingFence(ctx, func(ctx context.Context) error {
		owner, err := s.billingCompanies.BillingCompanyOwner(ctx, targetID, company, customerID)
		if err != nil {
			return err
		}
		if owner != "" {
			return ErrBillingCompanyConflict
		}
		mapping := BillingCompany{TenantID: customerID, TargetID: targetID, ExternalCompanyID: company, MappedBy: actor.Email}
		_, err = s.emit(ctx, EventTenantBillingCompanySet, customerID, AuthorityEvent{BillingCompany: &mapping,
			Audit: AuditEvent{Type: EventTenantBillingCompanySet, TenantID: customerID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, Reason: "billing target " + targetID, At: now}})
		return err
	})
}

// ClearTenantBillingCompany removes a customer's mapping in one target; its
// periods are no longer pushed there.
func (s *Service) ClearTenantBillingCompany(ctx context.Context, actor Operator, customerID, targetID string) error {
	if err := s.requirePermission(ctx, actor, PermBillingWrite); err != nil {
		return err
	}
	if err := s.authorize(ctx, actor, customerID, OpProvision, ClassExport); err != nil {
		return err
	}
	if _, ok := s.billingTarget(targetID); !ok {
		return ErrBillingTargetUnknown
	}
	if err := s.requireBillingCompanies(); err != nil {
		return err
	}
	mapping := BillingCompany{TenantID: customerID, TargetID: targetID, MappedBy: actor.Email}
	_, err := s.emit(ctx, EventTenantBillingCompanyCleared, customerID, AuthorityEvent{BillingCompany: &mapping,
		Audit: AuditEvent{Type: EventTenantBillingCompanyCleared, TenantID: customerID,
			OperatorID: actor.ID, OperatorEmail: actor.Email, Reason: "billing target " + targetID, At: s.clock()}})
	return err
}

// TenantBillingCompanies is a customer's view: every configured target with
// the company it is mapped to there, if any.
type TenantBillingCompanies struct {
	Targets   []BillingTarget  `json:"targets"`
	Companies []BillingCompany `json:"companies"`
}

// ListTenantBillingCompanies reads a delegated customer's mappings.
func (s *Service) ListTenantBillingCompanies(ctx context.Context, actor Operator, customerID string) (TenantBillingCompanies, error) {
	if err := s.requireOperator(actor); err != nil {
		return TenantBillingCompanies{}, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRead); err != nil {
		return TenantBillingCompanies{}, err
	}
	out := TenantBillingCompanies{Targets: s.BillingTargets(), Companies: []BillingCompany{}}
	if s.billingCompanies == nil {
		return out, nil
	}
	companies, err := s.billingCompanies.BillingCompanies(ctx, customerID)
	if err != nil {
		return TenantBillingCompanies{}, err
	}
	if companies != nil {
		out.Companies = companies
	}
	return out, nil
}

// applyBillingCompany projects a mapping event.
func applyBillingCompany(ctx context.Context, tx pgx.Tx, eventType, eventTenant string, payload AuthorityEvent, effectiveAt time.Time) error {
	c := payload.BillingCompany
	if c == nil || c.TenantID == "" || c.TenantID != eventTenant || !billingTargetIDValid(c.TargetID) {
		return fmt.Errorf("provider: %s needs the mapping of its own customer", eventType)
	}
	if eventType == EventTenantBillingCompanyCleared {
		//trstctl:system-query — customer-keyed mapping written by the trusted Provider projection; the event's tenant names the row.
		_, err := tx.Exec(ctx, `DELETE FROM provider_billing_companies WHERE tenant_id = $1 AND target_id = $2`, c.TenantID, c.TargetID)
		return err
	}
	if _, err := normalizeExternalCompanyID(c.ExternalCompanyID); err != nil {
		return err
	}
	//trstctl:system-query — customer-keyed mapping written by the trusted Provider projection; the event's tenant names the row.
	_, err := tx.Exec(ctx, `INSERT INTO provider_billing_companies (tenant_id, target_id, external_company_id, mapped_by, mapped_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, target_id) DO UPDATE SET external_company_id = EXCLUDED.external_company_id,
		mapped_by = EXCLUDED.mapped_by, mapped_at = EXCLUDED.mapped_at`,
		c.TenantID, c.TargetID, c.ExternalCompanyID, c.MappedBy, effectiveAt)
	return err
}

func billingTargetIDValid(id string) bool {
	if id == "" || len(id) > 63 || id[0] == '-' {
		return false
	}
	for _, r := range id {
		lower, digit := r >= 'a' && r <= 'z', r >= '0' && r <= '9'
		if !lower && !digit && r != '-' {
			return false
		}
	}
	return true
}

// BillingSyncPush is one customer's usage period in one target as the plane
// shows it (MSP-2): queued, held with its reason, delivered or failed.
type BillingSyncPush struct {
	TargetID          string    `json:"target_id"`
	PeriodStart       time.Time `json:"period_start"`
	PeriodEnd         time.Time `json:"period_end"`
	Status            string    `json:"status"`
	ExternalCompanyID string    `json:"external_company_id,omitempty"`
	EvidenceDigest    string    `json:"evidence_digest,omitempty"`
	Reason            string    `json:"reason,omitempty"`
	ResponseStatus    int       `json:"response_status,omitempty"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// PSATicket is one alert subject's service ticket in a PSA target as the
// plane shows it (MSP-3): opening, open (with the PSA's ticket ID and the
// notes later alerts added), closing, closed, or failed with the reason.
type PSATicket struct {
	TargetID          string     `json:"target_id"`
	AlertKind         string     `json:"alert_kind"`
	Subject           string     `json:"subject"`
	Generation        int        `json:"generation"`
	Status            string     `json:"status"`
	ExternalCompanyID string     `json:"external_company_id"`
	ExternalTicketID  string     `json:"external_ticket_id,omitempty"`
	Summary           string     `json:"summary,omitempty"`
	Notes             int        `json:"notes"`
	Reason            string     `json:"reason,omitempty"`
	OpenedAt          *time.Time `json:"opened_at,omitempty"`
	ClosedAt          *time.Time `json:"closed_at,omitempty"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// PSATicketReader reads a customer's PSA tickets.
type PSATicketReader interface {
	PSATickets(ctx context.Context, tenantID string, limit int) ([]corestore.PSATicket, error)
}

// ListTenantPSATickets reads a delegated customer's PSA tickets, most
// recently changed first.
func (s *Service) ListTenantPSATickets(ctx context.Context, actor Operator, customerID string) ([]PSATicket, error) {
	if err := s.requireOperator(actor); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRead); err != nil {
		return nil, err
	}
	out := []PSATicket{}
	if s.psaTickets == nil {
		return out, nil
	}
	rows, err := s.psaTickets.PSATickets(ctx, customerID, 100)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		kind, subject, _ := strings.Cut(r.AlertKey, ":")
		out = append(out, PSATicket{TargetID: r.TargetID, AlertKind: kind, Subject: subject, Generation: r.Generation, Status: r.Status,
			ExternalCompanyID: r.ExternalCompanyID, ExternalTicketID: r.ExternalTicketID, Summary: r.Summary, Notes: r.Notes,
			Reason: r.Reason, OpenedAt: r.OpenedAt, ClosedAt: r.ClosedAt, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// RMMDevice is one device an RMM lists under a customer's organization, as
// the plane shows it (MSP-9): its agent (and how it matched), the health
// last reported back, and the agent action last run through the RMM.
type RMMDevice struct {
	TargetID     string    `json:"target_id"`
	DeviceID     string    `json:"device_id"`
	DeviceName   string    `json:"device_name,omitempty"`
	OrgID        string    `json:"org_id,omitempty"`
	Present      bool      `json:"present"`
	AgentID      string    `json:"agent_id,omitempty"`
	AgentMatch   string    `json:"agent_match,omitempty"`
	Health       string    `json:"health,omitempty"`
	Action       string    `json:"action,omitempty"`
	ActionStatus string    `json:"action_status,omitempty"`
	ActionReason string    `json:"action_reason,omitempty"`
	ActionBy     string    `json:"action_by,omitempty"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// RMMDeviceReader reads a customer's RMM devices.
type RMMDeviceReader interface {
	RMMDevices(ctx context.Context, tenantID string, limit int) ([]corestore.RMMDevice, error)
}

// DocRecord is one customer's record in one documentation target.
type DocRecord struct {
	TargetID     string     `json:"target_id"`
	OrgID        string     `json:"org_id,omitempty"`
	RecordID     string     `json:"record_id,omitempty"`
	Certificates int        `json:"certificates"`
	NextExpiry   *time.Time `json:"next_expiry,omitempty"`
	Status       string     `json:"status"`
	Reason       string     `json:"reason,omitempty"`
	SyncedAt     *time.Time `json:"synced_at,omitempty"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

// DocRecordReader reads a customer's documentation records.
type DocRecordReader interface {
	DocRecords(ctx context.Context, tenantID string, limit int) ([]corestore.DocRecord, error)
}

// ListTenantDocRecords reads a delegated customer's documentation records.
func (s *Service) ListTenantDocRecords(ctx context.Context, actor Operator, customerID string) ([]DocRecord, error) {
	if err := s.requireOperator(actor); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRead); err != nil {
		return nil, err
	}
	out := []DocRecord{}
	if s.docRecords == nil {
		return out, nil
	}
	rows, err := s.docRecords.DocRecords(ctx, customerID, 100)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out = append(out, DocRecord{TargetID: r.TargetID, OrgID: r.OrgID, RecordID: r.RecordID, Certificates: r.Certificates, NextExpiry: r.NextExpiry,
			Status: r.Status, Reason: r.Reason, SyncedAt: r.SyncedAt, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// RMMActionQueuer queues an agent action on one of a customer's RMM devices
// (MSP-9): core records the request in the customer's event log and runs it
// through the outbox. requestKey makes a retried request queue one action.
type RMMActionQueuer interface {
	QueueRMMAction(ctx context.Context, tenantID, targetID, deviceID, action, by, requestKey string) (string, error)
}

var (
	// ErrRMMActionInvalid refuses an action other than install, upgrade
	// or remove.
	ErrRMMActionInvalid = errors.New("provider: an RMM agent action is install, upgrade or remove")
	// ErrRMMActionsUnavailable refuses actions on a deployment whose
	// command spine is not assembled.
	ErrRMMActionsUnavailable = errors.New("provider: RMM agent actions are not available on this deployment")
)

func (s *Service) hasRMMTarget() bool {
	for _, t := range s.billingTargets {
		if t.RMM {
			return true
		}
	}
	return false
}

// RequestTenantRMMAction asks the RMM to install, upgrade or remove the
// trstctl agent on one of a delegated customer's devices (MSP-9). The
// request is recorded in the customer's event log with the operator; an
// install carries a one-time enrollment token for the customer's own tenant,
// minted when the RMM runs it. It reports the request's event ID.
func (s *Service) RequestTenantRMMAction(ctx context.Context, actor Operator, customerID, targetID, deviceID, action string) (string, error) {
	if err := s.requirePermission(ctx, actor, PermRMMWrite); err != nil {
		return "", err
	}
	if err := s.authorize(ctx, actor, customerID, OpProvision, ClassEnroll); err != nil {
		return "", err
	}
	if t, ok := s.billingTarget(targetID); !ok || !t.RMM {
		return "", ErrBillingTargetUnknown
	}
	switch action {
	case "install", "upgrade", "remove":
	default:
		return "", ErrRMMActionInvalid
	}
	if s.rmmActions == nil {
		return "", ErrRMMActionsUnavailable
	}
	key := mutationKeyFromContext(ctx)
	if key == "" {
		return "", operatorInput(errors.New("provider: Idempotency-Key header is required for mutations"))
	}
	// Keep the email for display. The protected request event binds the
	// queued action to the authenticated operator's stable ID and role.
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: "provider:" + actor.ID, Roles: []string{"provider:" + string(actor.Role)}})
	return s.rmmActions.QueueRMMAction(ctx, customerID, targetID, deviceID, action, actor.Email, key)
}

// ListTenantRMMDevices reads a delegated customer's RMM devices.
func (s *Service) ListTenantRMMDevices(ctx context.Context, actor Operator, customerID string) ([]RMMDevice, error) {
	if err := s.requireOperator(actor); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRead); err != nil {
		return nil, err
	}
	out := []RMMDevice{}
	if s.rmmDevices == nil {
		return out, nil
	}
	rows, err := s.rmmDevices.RMMDevices(ctx, customerID, 2000)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out = append(out, RMMDevice{TargetID: r.TargetID, DeviceID: r.DeviceID, DeviceName: r.DeviceName, OrgID: r.OrgID, Present: r.Present,
			AgentID: r.AgentID, AgentMatch: r.AgentMatch, Health: r.Health, Action: r.Action, ActionStatus: r.ActionStatus,
			ActionReason: r.ActionReason, ActionBy: r.ActionBy, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}

// BillingSyncPushReader reads a customer's recorded pushes.
type BillingSyncPushReader interface {
	BillingSyncPushes(ctx context.Context, tenantID string, limit int) ([]corestore.BillingSyncPush, error)
}

// ListTenantBillingSyncPushes reads a delegated customer's recent pushes,
// newest period first.
func (s *Service) ListTenantBillingSyncPushes(ctx context.Context, actor Operator, customerID string) ([]BillingSyncPush, error) {
	if err := s.requireOperator(actor); err != nil {
		return nil, err
	}
	if err := s.authorize(ctx, actor, customerID, OpRead, ClassRead); err != nil {
		return nil, err
	}
	out := []BillingSyncPush{}
	if s.billingSyncPushes == nil {
		return out, nil
	}
	rows, err := s.billingSyncPushes.BillingSyncPushes(ctx, customerID, 100)
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out = append(out, BillingSyncPush{TargetID: r.TargetID, PeriodStart: r.PeriodStart, PeriodEnd: r.PeriodEnd, Status: r.Status,
			ExternalCompanyID: r.ExternalCompanyID, EvidenceDigest: r.EvidenceDigest, Reason: r.Reason,
			ResponseStatus: r.ResponseStatus, UpdatedAt: r.UpdatedAt})
	}
	return out, nil
}
