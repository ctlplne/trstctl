// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/license"
	"trstctl.com/trstctl/internal/orchestrator"
)

const (
	AuditTenantProvisioned            = "provider.tenant_provision"
	AuditTenantSuspended              = "provider.tenant_suspend"
	AuditTenantResumed                = "provider.tenant_resume"
	AuditTenantOffboarded             = "provider.tenant_offboard"
	AuditTenantErasureRequested       = "provider.tenant_erasure.requested"
	AuditUnregisteredTenantOffboarded = "provider.unregistered_tenant.offboarded"
	AuditTenantErasureFailed          = "provider.tenant_erasure.failed"
	AuditTenantErasureCompleted       = "provider.tenant_erasure.completed"
	AuditBreakGlassRequested          = "provider.breakglass_request"
	AuditBreakGlassConsented          = "provider.breakglass_consent"
	AuditBreakGlassDenied             = "provider.breakglass_deny"
	AuditBreakGlassWithdrawn          = "provider.breakglass_withdrawn"
	AuditBreakGlassAccessed           = "provider.breakglass_access"
	providerAuditTenant               = providerAuthorityTenant
	legacyProviderAuditTenant         = events.LegacyProviderGlobalAuditScope
	defaultMaxBreakGlassTTL           = 2 * time.Hour
	defaultBreakGlassTTL              = 30 * time.Minute
)

// Config wires the provider service. Core supplies this only through the tagged
// EE attach seam when the provider-plane feature is licensed.
type Config struct {
	License *license.Manager
	Store   Store
	Audit   AuditSink
	// Mutations is the AN-2 command boundary. Production supplies one immutable
	// event sink whose projection owns provider read tables. Nil retains the
	// in-memory unit-test adapter only; the assembled binary never leaves it nil.
	Mutations MutationSink
	// Activity derives operator-visible evidence from the same immutable
	// Provider event history. Production wires the event log; nil fails the
	// activity read closed rather than inventing an empty history.
	Activity ActivitySource
	// Idempotency caches the exact HTTP result around the independently durable
	// event receiver. Production supplies the shared PostgreSQL ledger and
	// tenant-bound result protector; nil is limited to in-memory unit adapters.
	Idempotency *orchestrator.Idempotency
	// Offboarding executes the event-bound core erase through the server's
	// assembled orchestrator. Production supplies it after spine assembly.
	Offboarding *TenantOffboarder
	// Authenticator verifies a provider operator credential. NIL MEANS THE
	// PROVIDER PLANE REFUSES EVERY REQUEST, which is the only safe default.
	//
	// It exists because the previous code had no notion of verification at all:
	// operatorFromRequest parsed "Bearer provider:<id>:<email>" for SHAPE and
	// returned Operator{Role: OperatorAdmin, MFA: true}. Any string in that form
	// was a provider administrator. On a provider-tier binary /provider/ is
	// mounted on the root mux behind nothing but a bulkhead, so tenant create,
	// suspend, offboard and break-glass were reachable unauthenticated.
	//
	// Failing closed rather than shipping a placeholder verifier is deliberate:
	// a placeholder is how the previous behaviour came to exist, and a provider
	// plane that returns 503 until somebody wires real authentication is
	// strictly better than one that authorises everybody in the meantime.
	Authenticator OperatorAuthenticator
	// Delegations supplies which customers each operator may act on. NIL MEANS
	// THE PROVIDER PLANE REFUSES EVERY CUSTOMER-SCOPED ACTION, for the same
	// reason Authenticator has no default: authentication answers who an
	// operator is and answers nothing about which customers they may touch, and
	// a plane that cannot express the partition hands every operator the union
	// of every customer's risk.
	Delegations DelegationSource
	// Access is the event-projected operator lifecycle and complete delegation
	// inventory used by provider-admin access management. Nil fails that surface
	// closed; it never falls back to token claims as directory state.
	Access OperatorAccessStore
	// SAML owns the Provider-plane SP endpoints and separate browser session.
	// Nil simply means SAML is not one of the configured identity methods.
	SAML *SAMLAuthenticator
	// OIDCLogin serves the Provider console's OIDC code flow and its session
	// (A222). Nil means browser sign-in through OIDC is not configured.
	OIDCLogin *OIDCLogin
	// SCIM owns Provider workforce joiner/leaver provisioning. The handler binds
	// it to Access and Mutations; nil means no Provider SCIM endpoint is served.
	SCIM *SCIMConfig
	// Brands is the durable white-label store (L3). NIL MEANS BRAND
	// ADMINISTRATION REFUSES, like Quotas: a brand that cannot survive a
	// restart is not a white-label guarantee.
	Brands BrandStore
	// ReservedBrandHosts are the deployment's own console and sign-in host names; a
	// tenant brand may not bind one as its custom_domain (C0221).
	ReservedBrandHosts []string
	// Quotas is the durable per-customer limit store (L2). NIL MEANS QUOTA
	// ADMINISTRATION REFUSES: accepting a cap that cannot survive a restart
	// would tell a provider their customer is limited when nothing is.
	Quotas QuotaStore
	// TenantConsent (A95) reads the customer's own consent policy and decisions.
	TenantConsent TenantConsentReader
	// TenantPermissions reads what the customer tenant lets a provider do,
	// class by class. Nil means the customer's permissions are not consulted.
	TenantPermissions TenantPermissionReader
	// AuditStreams (A96) reports a customer lane's audit stream for the assurance console.
	AuditStreams AuditStreamReader
	// Evidence is the L2 canonical document builder's durable reader,
	// reconciler, and isolated-signer-backed signer. The Provider handler owns
	// authentication plus delegation; billing owns the bytes. A nil Reader
	// leaves the Provider evidence routes unserved rather than reporting an
	// unmetered customer as zero usage.
	Evidence billing.EvidenceDeps
	// EvidenceVerificationJWKS is public-only trust for the exact signer above.
	// It is copied into the handler and served to authenticated Provider staff
	// so the console verifies the detached JWS rather than trusting a green
	// `signable` field from the same response.
	EvidenceVerificationJWKS []byte
	// ReceiptKey is the audit-evidence key that signs erasure receipts.
	ReceiptKey *jose.SigningKey
	Telemetry  TelemetryReader
	// Drills runs the on-demand isolation drill (L3). NIL MEANS THE DRILL
	// ENDPOINT REFUSES: a provider must not be told isolation "passed" by a
	// plane that has nothing wired to actually test it.
	Drills IsolationDriller
	// Templates holds customers to versioned tenant templates. A nil store or
	// baseline leaves the template routes refusing, never half-applying.
	Templates TemplateDeps
	// BillingTargets are the deployment's configured billing systems
	// (provider.billing_sync.targets, MSP-2); BillingCompanies the durable
	// customer-to-company mappings. Without the store, mapping refuses.
	BillingTargets   []BillingTarget
	BillingCompanies BillingCompanyStore
	// BillingSyncPushes reads each customer's recorded usage pushes.
	BillingSyncPushes BillingSyncPushReader
	// PSATickets reads each customer's PSA tickets (MSP-3).
	PSATickets PSATicketReader
	// RMMDevices reads each customer's RMM devices (MSP-9).
	RMMDevices RMMDeviceReader
	// RMMActions queues an agent action on a customer's RMM device through
	// core (MSP-9); production supplies the orchestrator once the spine is
	// assembled. Nil leaves the action route refusing.
	RMMActions RMMActionQueuer
	// UncertainDeliveries lists and requests the release of a customer's
	// uncertain deliveries through core; production supplies it once the spine is
	// assembled. Nil leaves those routes refusing.
	UncertainDeliveries UncertainDeliveryAdmin
	// DocRecords reads each customer's documentation records (MSP-14).
	DocRecords DocRecordReader
	// Reports reads customers' signed assurance reports from core (A187). Nil
	// leaves the report routes refusing.
	Reports api.TenantReportReader
	// Notices tells a customer's administrators, by the workspace's channels.
	Notices ProviderNotices
	// Work opens and enters work sessions in customers' workspaces.
	Work             api.ProviderWorkService
	Clock            func() time.Time
	MaxBreakGlassTTL time.Duration
	// Names are the DNS names recorded for customers. Nil means those routes are not served.
	Names *DNSNames
	// SignIns records customers' sign-ins, and Invitations makes the link for a customer's
	// first administrator.
	SignIns     *SignIns
	Invitations api.ProviderInvitationService
}

// OperatorAuthenticator verifies a provider-operator credential from a request.
//
// Implementations MUST verify the credential cryptographically or against a
// durable store; parsing it is not verification. Returning ok=false must be the
// answer for anything not positively authenticated.
type OperatorAuthenticator interface {
	AuthenticateOperator(r *http.Request) (Operator, bool)
}

// ProvisionRequest creates a tenant lifecycle record.
type ProvisionRequest struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// BreakGlassRequest opens a pending tenant-consent grant.
type BreakGlassRequest struct {
	TenantID string        `json:"tenant_id"`
	Reason   string        `json:"reason"`
	TTL      time.Duration `json:"ttl"`
}

// customerSlug is what a customer's short name may look like.
var customerSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// AuditEvent is the provider audit stream envelope.
type AuditEvent struct {
	Type          string    `json:"type"`
	TenantID      string    `json:"tenant_id,omitempty"`
	OperatorID    string    `json:"operator_id,omitempty"`
	OperatorEmail string    `json:"operator_email,omitempty"`
	GrantID       string    `json:"grant_id,omitempty"`
	Subject       string    `json:"subject,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	At            time.Time `json:"at"`
}

type AuditSink interface {
	RecordProviderAudit(context.Context, AuditEvent) error
}

type TelemetryReader interface {
	TenantSnapshot(context.Context, string) (TenantSnapshot, error)
}

// legacyCustomerRevoker is an in-memory/config-file test seam only. The
// PostgreSQL delegation reader deliberately does not implement it; production
// offboarding removes delegation rows inside the authority projection.
type legacyCustomerRevoker interface {
	RevokeAllForCustomer(context.Context, string) error
}

// IsolationDriller runs an on-demand tenant-isolation drill and reports the
// outcome. The provider plane holds only this narrow interface so it does not
// depend on the core store's drill implementation; the attach seam adapts the
// core store to it.
type IsolationDriller interface {
	RunIsolationDrill(ctx context.Context) (IsolationDrillReport, error)
}

// IsolationDrillCheck is one assertion in a drill and whether it held.
type IsolationDrillCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// IsolationDrillReport is the outcome the provider console shows and records.
type IsolationDrillReport struct {
	Passed bool                  `json:"passed"`
	Checks []IsolationDrillCheck `json:"checks"`
	RanAt  time.Time             `json:"ran_at"`
}

// Service enforces provider privilege-domain, license, tenant-band, and
// break-glass rules over the storage boundary.
type Service struct {
	work                api.ProviderWorkService
	names               *DNSNames
	signIns             *SignIns
	invitations         api.ProviderInvitationService
	notices             ProviderNotices
	license             *license.Manager
	store               Store
	audit               AuditSink
	mutations           MutationSink
	offboarding         *TenantOffboarder
	receiptKey          *jose.SigningKey
	activity            ActivitySource
	authenticator       OperatorAuthenticator
	delegations         DelegationSource
	access              OperatorAccessStore
	telemetry           TelemetryReader
	quotas              QuotaStore
	brands              BrandStore
	drills              IsolationDriller
	tenantConsent       TenantConsentReader
	tenantPermissions   TenantPermissionReader
	readEvents          readEventLimiter
	auditStreams        AuditStreamReader
	templates           TemplateDeps
	billingTargets      []BillingTarget
	billingCompanies    BillingCompanyStore
	billingSyncPushes   BillingSyncPushReader
	psaTickets          PSATicketReader
	rmmDevices          RMMDeviceReader
	rmmActions          RMMActionQueuer
	uncertainDeliveries UncertainDeliveryAdmin
	docRecords          DocRecordReader
	reports             api.TenantReportReader
	clock               func() time.Time
	maxBreakGlassTTL    time.Duration
	reservedHosts       map[string]bool
}

func NewService(cfg Config) *Service {
	lic := cfg.License
	if lic == nil {
		lic = license.Community()
	}
	store := cfg.Store
	if store == nil {
		store = NewMemStore()
	}
	audit := cfg.Audit
	if audit == nil {
		audit = noopAudit{}
	}
	telemetry := cfg.Telemetry
	if telemetry == nil {
		telemetry = emptyTelemetry{}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	maxTTL := cfg.MaxBreakGlassTTL
	if maxTTL <= 0 {
		maxTTL = defaultMaxBreakGlassTTL
	}
	// cfg.Authenticator is passed through UNCHANGED, with no default. Every
	// other dependency above falls back to a working stand-in; this one must
	// not, because the safe stand-in for "who is this caller" does not exist.
	// Nil here means the handler refuses every request.
	// delegations is deliberately NOT defaulted. A default here would be a
	// default answer to "which customers may this operator touch", and the only
	// safe default answer is none.
	return &Service{
		work: cfg.Work, names: cfg.Names, signIns: cfg.SignIns, invitations: cfg.Invitations,
		notices: cfg.Notices, license: lic, store: store, audit: audit, authenticator: cfg.Authenticator,
		mutations: cfg.Mutations, activity: cfg.Activity, offboarding: cfg.Offboarding, receiptKey: cfg.ReceiptKey,
		delegations: cfg.Delegations, access: cfg.Access, telemetry: telemetry, quotas: cfg.Quotas, brands: cfg.Brands, reservedHosts: reservedBrandHostSet(cfg.ReservedBrandHosts),
		drills: cfg.Drills, tenantConsent: cfg.TenantConsent, tenantPermissions: cfg.TenantPermissions, auditStreams: cfg.AuditStreams, templates: cfg.Templates, reports: cfg.Reports, clock: clock, maxBreakGlassTTL: maxTTL,
		billingTargets: append([]BillingTarget(nil), cfg.BillingTargets...), billingCompanies: cfg.BillingCompanies,
		billingSyncPushes: cfg.BillingSyncPushes, psaTickets: cfg.PSATickets, rmmDevices: cfg.RMMDevices, rmmActions: cfg.RMMActions, uncertainDeliveries: cfg.UncertainDeliveries, docRecords: cfg.DocRecords}
}

// ListActivity returns newest-first immutable Provider authority evidence,
// limited to the customers currently delegated to actor. Deployment-wide
// isolation-drill evidence is visible only to a Provider administrator.
// ListActivity returns the newest activity the operator may see, at most limit rows. With
// before set it returns the rows older than that sequence number, and more says whether older
// rows that the operator may see remain.
func (s *Service) ListActivity(ctx context.Context, actor Operator, limit int, before uint64) (items []ProviderActivity, more bool, err error) {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return nil, false, ErrUnlicensed
	}
	if err := s.requireOperator(actor); err != nil {
		return nil, false, err
	}
	if s.activity == nil {
		return nil, false, errors.New("provider: immutable activity source is not configured")
	}
	if s.delegations == nil {
		return nil, false, fmt.Errorf("%w: no delegation source is configured", ErrForbidden)
	}
	set, err := s.delegations.Delegations(ctx)
	if err != nil {
		return nil, false, fmt.Errorf("%w: delegations could not be read", ErrForbidden)
	}
	visible := map[string]bool{}
	for _, customer := range set.CustomersFor(actor.ID) {
		visible[customer] = true
	}
	all, err := s.activity.ProviderActivity(ctx)
	if err != nil {
		return nil, false, err
	}
	if limit <= 0 {
		limit = defaultProviderActivityLimit
	}
	if limit > maxProviderActivityLimit {
		limit = maxProviderActivityLimit
	}
	out := make([]ProviderActivity, 0, maxProviderActivityLimit)
	for index := len(all) - 1; index >= 0; index-- {
		item := all[index]
		if before != 0 && item.Sequence >= before {
			continue
		}
		// A deletion revokes customer grants. Its original operator must still
		// be able to recover that exact command's result, just as with the
		// bound HTTP receipt. This exposes no customer snapshot or other actor's
		// undelegated activity and does not confer authority for a new command.
		ownErasure := item.RequestEventID != "" && item.OperatorID == actor.ID
		item.CanContinueOffboard = ownErasure && item.Type == AuditTenantErasureRequested &&
			item.OffboardState == "pending" && s.requirePermission(ctx, actor, PermTenantsLifecycle) == nil
		if ownErasure || visible[item.TenantID] ||
			((item.TenantID == providerAuditTenant || item.TenantID == legacyProviderAuditTenant) && actor.Role == OperatorAdmin) {
			if len(out) == limit {
				return out, true, nil
			}
			out = append(out, item)
		}
	}
	return out, false, nil
}

func (s *Service) Provision(ctx context.Context, actor Operator, req ProvisionRequest) (Tenant, error) {
	if err := s.requirePermission(ctx, actor, PermTenantsProvision); err != nil {
		return Tenant{}, err
	}
	slug := strings.TrimSpace(req.Slug)
	name := strings.TrimSpace(req.Name)
	if slug == "" || name == "" {
		return Tenant{}, operatorInput(errors.New("provider: tenant slug and name are required"))
	}
	// The customer does not exist yet, so the grant is over the ID it WILL get.
	// Onboarding is scoped like every other operation rather than being a
	// blanket "may create customers": an operator who can conjure a tenancy of
	// any name can conjure one whose name collides with a real customer's.
	//
	// The id is a uuid derived deterministically from the slug (not "tenant-"+
	// slug) so it fits the durable registry's uuid key and lines up with the
	// core tenant world every other provider table keys on — quotas, meters,
	// and the per-customer certificate count all live under this same uuid. It
	// must be deterministic, not random, precisely because we authorize against
	// it here BEFORE the row exists: a random id could not be pre-delegated.
	// Said before the grant is looked up: a name that cannot exist would otherwise read as a
	// missing grant.
	if !customerSlug.MatchString(slug) {
		return Tenant{}, operatorInput(fmt.Errorf("provider: %q cannot be a short name; use 1 to 63 letters, digits, hyphens, dots or underscores, starting with a letter or digit, such as acme-robotics", slug))
	}
	id := CustomerID(slug)
	if err := s.authorize(ctx, actor, id, OpProvision, ClassNone); err != nil {
		return Tenant{}, err
	}
	var result Tenant
	provision := func(commandCtx context.Context) error {
		// C0222: provisioning is create-only. An existing registry row is returned
		// unchanged when the request describes the same active customer, and is a
		// state conflict otherwise; it is never overwritten back to active (that would
		// bypass the resume grant and the suspension/offboarding quiescence rules).
		existing, err := s.store.Tenant(commandCtx, id)
		switch {
		case err == nil:
			if existing.Status == TenantActive && existing.Name == name && strings.EqualFold(existing.Slug, slug) {
				result = existing
				return nil
			}
			return ErrTenantStateConflict
		case !errors.Is(err, ErrNotFound):
			return err
		}
		if band := s.license.TenantBand(); band > 0 {
			replay := false
			if sink, ok := s.mutations.(*EventMutationSink); ok {
				var err error
				replay, err = sink.HasMutationReceipt(commandCtx, id, mutationKeyFromContext(commandCtx))
				if err != nil {
					return err
				}
			}
			if !replay {
				count, err := s.store.CountBillableTenants(commandCtx)
				if err != nil {
					return err
				}
				if count >= band {
					return ErrTenantBandExhausted
				}
			}
		}
		now := s.clock()
		tenant := Tenant{ID: id, Slug: slug, Name: name, Status: TenantActive, CreatedAt: now, UpdatedAt: now}
		if s.mutations != nil {
			canonical, err := s.emit(commandCtx, AuditTenantProvisioned, tenant.ID, AuthorityEvent{Tenant: &tenant,
				Audit: AuditEvent{Type: AuditTenantProvisioned, TenantID: tenant.ID,
					OperatorID: actor.ID, OperatorEmail: actor.Email, At: now}})
			if err != nil {
				return err
			}
			if canonical.Tenant == nil {
				return errors.New("provider: canonical provision event has no tenant result")
			}
			tenant = *canonical.Tenant
		} else {
			legacy, ok := s.store.(legacyMutableStore)
			if !ok {
				return errors.New("provider: production stores require the event mutation sink")
			}
			var err error
			tenant, err = legacy.CreateTenant(commandCtx, tenant)
			if err != nil {
				return err
			}
			if err := s.record(commandCtx, AuditEvent{Type: AuditTenantProvisioned, TenantID: tenant.ID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, At: now}); err != nil {
				return err
			}
		}
		result = tenant
		return nil
	}
	if sink, ok := s.mutations.(*EventMutationSink); ok {
		if err := sink.withMutationFence(ctx, provision); err != nil {
			return Tenant{}, err
		}
	} else if err := provision(ctx); err != nil {
		return Tenant{}, err
	}
	return result, nil
}

// ListTenants returns only the customers this operator is delegated.
//
// The unfiltered version leaked the provider's whole customer list to every
// operator. That is a disclosure on its own — a competitor's engineer working
// one tenancy could read the names of every other customer the provider has —
// and it is also the reconnaissance step for the cross-customer action the
// delegation set refuses: you cannot ask to suspend a tenancy you cannot name.
//
// Filtering here rather than in the handler because the handler is not the only
// caller, and a list built from an unfiltered read is one refactor away from
// being returned.
//
// Listing is governed by the delegation filter alone, with no customer
// permission class, and that is deliberate. It returns the provider's own
// registry row (id, slug, name, status): what the provider typed when it
// provisioned the customer, not anything the customer holds. Putting it under
// the customer's read class would let a customer that refuses read hide itself
// from the operator who must still suspend it or answer its support call, and
// a refused customer would drop out of every operator's list silently. What the
// customer does hold (snapshots, reports, isolation assurance) stays under
// read, and every such read is recorded in the customer's history.
func (s *Service) ListTenants(ctx context.Context, actor Operator) ([]Tenant, error) {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return nil, ErrUnlicensed
	}
	if err := s.requireOperator(actor); err != nil {
		return nil, err
	}
	if s.delegations == nil {
		return nil, fmt.Errorf("%w: no delegation source is configured", ErrForbidden)
	}
	set, err := s.delegations.Delegations(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: delegations could not be read", ErrForbidden)
	}
	visible := map[string]bool{}
	for _, customer := range set.CustomersFor(actor.ID) {
		visible[customer] = true
	}
	all, err := s.store.ListTenants(ctx)
	if err != nil {
		return nil, err
	}
	// Non-nil empty rather than nil: an operator with no delegations gets an
	// empty list, which is the true answer, not a null the caller may render as
	// "could not load".
	out := make([]Tenant, 0, len(all))
	for _, t := range all {
		if visible[t.ID] {
			out = append(out, t)
		}
	}
	return out, nil
}

// ListBreakGlassGrants gives only an exact customer's delegated emergency
// operators a bounded, stable queue. It does not grant use of any listed
// request; results still require the requester, two consents, and live access.
func (s *Service) ListBreakGlassGrants(ctx context.Context, actor Operator, customerID string, limit int, before string) (BreakGlassGrantPage, error) {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return BreakGlassGrantPage{}, ErrUnlicensed
	}
	if err := s.requireOperator(actor); err != nil {
		return BreakGlassGrantPage{}, err
	}
	if err := s.authorize(ctx, actor, customerID, OpBreakGlass, ClassNone); err != nil {
		return BreakGlassGrantPage{}, err
	}
	if limit < 1 || limit > 100 || len(before) > 128 {
		return BreakGlassGrantPage{}, operatorInput(errors.New("provider: emergency queue limit or cursor is invalid"))
	}
	grants, err := s.store.ListBreakGlassGrants(ctx, customerID, limit+1, before)
	if err != nil {
		return BreakGlassGrantPage{}, err
	}
	page := BreakGlassGrantPage{Items: make([]BreakGlassGrantView, 0, limit)}
	now := s.clock()
	if len(grants) > limit {
		page.NextCursor = grants[limit-1].ID
		grants = grants[:limit]
	}
	for _, grant := range grants {
		view := BreakGlassGrantView{BreakGlassGrant: grant, State: grant.State(now)}
		if standing, err := s.tenantConsentStanding(ctx, grant.TenantID, grant.ID); err == nil {
			standing = standing.atLeast(grant)
			view.TenantConsentRequired, view.TenantApprovals, view.TenantDenied = standing.required, standing.approvals, standing.denied
		}
		page.Items = append(page.Items, view)
	}
	return page, nil
}

// RunIsolationDrill runs the on-demand tenant-isolation drill and records an
// attestation of the outcome.
//
// This is deployment-wide assurance, not a per-customer read, so it is gated on
// provider ADMIN rather than a per-customer delegation: no single customer
// "owns" the isolation invariant, and an operator delegated one tenancy has no
// standing to probe the whole deployment. The attestation is recorded whatever
// the result — a FAILED drill is the one you most need on the record, so a
// failure is returned as a report with Passed=false, not swallowed as an error.
func (s *Service) RunIsolationDrill(ctx context.Context, actor Operator) (IsolationDrillReport, error) {
	if err := s.requirePermission(ctx, actor, PermIsolationDrill); err != nil {
		return IsolationDrillReport{}, err
	}
	if s.drills == nil {
		return IsolationDrillReport{}, fmt.Errorf("%w: no isolation driller is attached on this deployment, so a "+
			"drill result would be fabricated; refusing to report a pass nothing tested", ErrForbidden)
	}
	report, err := s.drills.RunIsolationDrill(ctx)
	if err != nil {
		return IsolationDrillReport{}, err
	}
	report.RanAt = s.clock()
	outcome := "passed"
	if !report.Passed {
		outcome = "failed"
	}
	audit := AuditEvent{Type: "provider.isolation.drill", OperatorID: actor.ID,
		OperatorEmail: actor.Email, Reason: outcome, At: report.RanAt}
	if s.mutations != nil {
		canonical, err := s.emit(ctx, audit.Type, providerAuditTenant, AuthorityEvent{Audit: audit, Drill: &report})
		if err != nil {
			return IsolationDrillReport{}, err
		}
		if canonical.Drill == nil {
			return IsolationDrillReport{}, errors.New("provider: canonical isolation-drill event has no report")
		}
		report = *canonical.Drill
	} else if err := s.record(ctx, audit); err != nil {
		return IsolationDrillReport{}, err
	}
	return report, nil
}

func (s *Service) Suspend(ctx context.Context, actor Operator, tenantID string) error {
	return s.setTenantStatus(ctx, actor, tenantID, TenantSuspended, AuditTenantSuspended)
}

// Resume reactivates a suspended customer under its own explicit delegation.
func (s *Service) Resume(ctx context.Context, actor Operator, tenantID string) error {
	return s.setTenantStatus(ctx, actor, tenantID, TenantActive, AuditTenantResumed)
}

func (s *Service) Offboard(ctx context.Context, actor Operator, tenantID string) error {
	if s.offboarding != nil {
		return s.offboarding.execute(ctx, s, actor, tenantID)
	}
	return s.setTenantStatus(ctx, actor, tenantID, TenantOffboarded, AuditTenantOffboarded)
}

func (s *Service) ContinueOffboard(ctx context.Context, actor Operator, tenantID, requestID string) error {
	if s.offboarding == nil || requestID == "" {
		return ErrMutationConflict
	}
	return s.offboarding.continueRequest(ctx, s, actor, tenantID, requestID)
}

func (s *Service) DirectTenantSnapshot(ctx context.Context, actor Operator, tenantID string) (TenantSnapshot, error) {
	if err := s.requireOperator(actor); err != nil {
		return TenantSnapshot{}, err
	}
	// A snapshot is a read of a customer's whole estate, so it is delegated
	// like any other action. "Read-only" is not "harmless" when the thing read
	// is another customer's inventory.
	if err := s.authorize(ctx, actor, tenantID, OpRead, ClassRead); err != nil {
		return TenantSnapshot{}, err
	}
	// The one provider read that leaves no other trace: record it in the
	// customer's own history (at most once per operator and tenant per five
	// minutes). A read that cannot be recorded is not served.
	if err := s.noteTenantRead(ctx, actor, tenantID, "tenant_snapshot"); err != nil {
		return TenantSnapshot{}, err
	}
	snapshot, err := s.store.DirectTenantSnapshot(ctx, tenantID)
	if err == nil || errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) {
		return snapshot, err
	}
	// Do not turn a PostgreSQL/network failure into bad input or expose its
	// internals. The Provider console renders this stable 503 as "unavailable"
	// and never converts it into a healthy zero.
	return TenantSnapshot{}, ErrTenantSnapshotUnavailable
}

func (s *Service) RequestBreakGlass(ctx context.Context, actor Operator, req BreakGlassRequest) (BreakGlassGrant, error) {
	if err := s.requirePermission(ctx, actor, PermBreakGlassRequest); err != nil {
		return BreakGlassGrant{}, err
	}
	if strings.TrimSpace(req.Reason) == "" {
		return BreakGlassGrant{}, ErrBreakGlassReasonRequired
	}
	if req.TTL == 0 {
		req.TTL = defaultBreakGlassTTL
	}
	if req.TTL < 0 || req.TTL > s.maxBreakGlassTTL {
		return BreakGlassGrant{}, ErrBreakGlassInvalidDuration
	}
	// Break-glass is its own grant. An operator trusted to run a customer's
	// day-to-day tenancy is not automatically trusted to ask for emergency
	// access into it, and the tenant consent that follows is a second gate, not
	// a substitute for this one.
	if err := s.authorize(ctx, actor, req.TenantID, OpBreakGlass, ClassNone); err != nil {
		return BreakGlassGrant{}, err
	}
	if _, err := s.store.Tenant(ctx, req.TenantID); err != nil {
		return BreakGlassGrant{}, err
	}
	now := s.clock()
	// C0370: record the customer's consent rule now; a later downgrade of it
	// cannot release this grant.
	standing, err := s.tenantConsentStanding(ctx, req.TenantID, "")
	if err != nil {
		return BreakGlassGrant{}, err
	}
	grant := BreakGlassGrant{
		PolicyConsentRequired: standing.required, PolicyConsentApprovals: standing.needed,
		TenantID:      req.TenantID,
		OperatorID:    actor.ID,
		OperatorEmail: actor.Email,
		Reason:        strings.TrimSpace(req.Reason),
		RequestedAt:   now,
		ExpiresAt:     now.Add(req.TTL),
	}
	if s.mutations != nil {
		grant.ID = stableGrantID(req.TenantID, mutationKeyFromContext(ctx))
		canonical, err := s.emit(ctx, AuditBreakGlassRequested, grant.TenantID, AuthorityEvent{Grant: &grant,
			Audit: AuditEvent{Type: AuditBreakGlassRequested, TenantID: grant.TenantID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, GrantID: grant.ID, Reason: grant.Reason, At: now}})
		if err != nil {
			return BreakGlassGrant{}, err
		}
		if canonical.Grant == nil {
			return BreakGlassGrant{}, errors.New("provider: canonical break-glass request has no grant")
		}
		grant = *canonical.Grant
		if err := s.noticeWaitingRequest(ctx, grant); err != nil {
			return BreakGlassGrant{}, err
		}
	} else {
		legacy, ok := s.store.(legacyMutableStore)
		if !ok {
			return BreakGlassGrant{}, errors.New("provider: production stores require the event mutation sink")
		}
		var err error
		grant, err = legacy.CreateBreakGlassGrant(ctx, grant)
		if err != nil {
			return BreakGlassGrant{}, err
		}
		if err := s.record(ctx, AuditEvent{Type: AuditBreakGlassRequested, TenantID: grant.TenantID,
			OperatorID: actor.ID, OperatorEmail: actor.Email, GrantID: grant.ID,
			Reason: grant.Reason, At: now}); err != nil {
			return BreakGlassGrant{}, err
		}
	}
	return grant, nil
}

// ConsentBreakGlass applies the same live customer authority to approvals and
// denials. An authenticated name alone cannot approve or veto another
// customer's emergency request.
// withAuthorityFence runs a read-decide-append command under the Provider authority
// fence, so the state it read cannot change between the read and the append (C0226,
// C0229). Stores without the event sink have no concurrent projection to fence.
func (s *Service) withAuthorityFence(ctx context.Context, fn func(context.Context) error) error {
	if sink, ok := s.mutations.(*EventMutationSink); ok {
		return sink.withMutationFence(ctx, fn)
	}
	return fn(ctx)
}

// ConsentBreakGlass records one operator's decision on a grant. The grant is read,
// its state checked and the decision appended under the authority fence (C0229): a
// racing approval can no longer overwrite a denial or withdrawal committed meanwhile.
func (s *Service) ConsentBreakGlass(ctx context.Context, actor Operator, tenantID, grantID string, approve bool) (BreakGlassGrant, error) {
	var out BreakGlassGrant
	err := s.withAuthorityFence(ctx, func(ctx context.Context) error {
		var err error
		out, err = s.consentBreakGlassFenced(ctx, actor, tenantID, grantID, approve)
		return err
	})
	if err != nil {
		return BreakGlassGrant{}, err
	}
	return out, nil
}

func (s *Service) consentBreakGlassFenced(ctx context.Context, actor Operator, tenantID, grantID string, approve bool) (BreakGlassGrant, error) {
	if err := s.requirePermission(ctx, actor, PermBreakGlassConsent); err != nil {
		return BreakGlassGrant{}, err
	}
	if err := s.authorize(ctx, actor, tenantID, OpBreakGlass, ClassNone); err != nil {
		return BreakGlassGrant{}, err
	}
	subject := strings.TrimSpace(actor.ID)
	grant, err := s.store.BreakGlassGrant(ctx, grantID)
	if err != nil {
		return BreakGlassGrant{}, err
	}
	if grant.TenantID != tenantID {
		return BreakGlassGrant{}, ErrForbidden
	}
	now := s.clock()
	switch grant.State(now) {
	case GrantPending, GrantAwaitingCoConsent:
		// Consentable states: nobody has approved yet, or one approver has and a
		// second is awaited.
	default:
		// Already active, denied, revoked, or expired — nothing to consent to.
		return BreakGlassGrant{}, ErrBreakGlassAlreadyResolved
	}

	// Every decision must be attributable, denial included. The approve path
	// below already refused an empty subject; the denial path did not, so a
	// caller with no identity could kill a break-glass grant and leave
	// DeniedBy blank. Denial is the cheap direction — one refusal is enough to
	// stop emergency access — which makes an anonymous veto during an incident
	// the more dangerous of the two, not the less.
	if subject == "" {
		return BreakGlassGrant{}, ErrForbidden
	}

	// The requester may withdraw a pending grant. An approver may deny it;
	// both close access, but they are distinct operator decisions and must be
	// distinguishable in the immutable audit history and derived queue state.
	// One approver's denial is enough even after the first consent.
	if !approve {
		grant.DeniedAt = now
		grant.DeniedBy = subject
		eventType := AuditBreakGlassDenied
		if subject == grant.OperatorID {
			eventType = AuditBreakGlassWithdrawn
		}
		if s.mutations != nil {
			canonical, emitErr := s.emit(ctx, eventType, grant.TenantID, AuthorityEvent{Grant: &grant,
				Audit: AuditEvent{Type: eventType, TenantID: grant.TenantID,
					GrantID: grant.ID, Subject: subject, At: now}})
			if emitErr != nil {
				return BreakGlassGrant{}, emitErr
			}
			if canonical.Grant == nil {
				return BreakGlassGrant{}, errors.New("provider: canonical break-glass denial has no grant")
			}
			grant = *canonical.Grant
		} else {
			legacy, ok := s.store.(legacyMutableStore)
			if !ok {
				return BreakGlassGrant{}, errors.New("provider: production stores require the event mutation sink")
			}
			grant, err = legacy.UpdateBreakGlassGrant(ctx, grant)
			if err != nil {
				return BreakGlassGrant{}, err
			}
			if err := s.record(ctx, AuditEvent{Type: eventType, TenantID: grant.TenantID,
				GrantID: grant.ID, Subject: subject, At: now}); err != nil {
				return BreakGlassGrant{}, err
			}
		}
		return grant, nil
	}

	// Two-person control on approval: never the requester, and the two approvers
	// must be distinct operators. A non-empty identity was required above.
	if subject == grant.OperatorID {
		return BreakGlassGrant{}, ErrBreakGlassConsentByRequester
	}
	// M0018: without Provider SCIM one person can sign in under two raw subjects (a
	// SAML subject and an OIDC sub). The requester's directory identity is its login
	// e-mail, so an approver presenting the same e-mail is the requester.
	approverEmail := strings.ToLower(strings.TrimSpace(actor.Email))
	if e := approverEmail; e != "" && e == strings.ToLower(strings.TrimSpace(grant.OperatorEmail)) {
		return BreakGlassGrant{}, ErrBreakGlassConsentByRequester
	}
	if grant.State(now) == GrantPending {
		grant.ConsentedAt = now
		grant.ConsentedBy = subject
		grant.ConsentedByEmail = approverEmail
	} else { // GrantAwaitingCoConsent
		if subject == grant.ConsentedBy {
			return BreakGlassGrant{}, ErrBreakGlassConsentNotDistinct
		}
		// M0018: the same person signing in by another method is not a second approver.
		if approverEmail != "" && approverEmail == strings.ToLower(strings.TrimSpace(grant.ConsentedByEmail)) {
			return BreakGlassGrant{}, ErrBreakGlassConsentNotDistinct
		}
		grant.SecondConsentedAt = now
		grant.SecondConsentedBy = subject
		grant.SecondConsentedByEmail = approverEmail
	}
	if s.mutations != nil {
		canonical, emitErr := s.emit(ctx, AuditBreakGlassConsented, grant.TenantID, AuthorityEvent{Grant: &grant,
			Audit: AuditEvent{Type: AuditBreakGlassConsented, TenantID: grant.TenantID,
				GrantID: grant.ID, Subject: subject, At: now}})
		if emitErr != nil {
			return BreakGlassGrant{}, emitErr
		}
		if canonical.Grant == nil {
			return BreakGlassGrant{}, errors.New("provider: canonical break-glass consent has no grant")
		}
		grant = *canonical.Grant
	} else {
		legacy, ok := s.store.(legacyMutableStore)
		if !ok {
			return BreakGlassGrant{}, errors.New("provider: production stores require the event mutation sink")
		}
		grant, err = legacy.UpdateBreakGlassGrant(ctx, grant)
		if err != nil {
			return BreakGlassGrant{}, err
		}
		if err := s.record(ctx, AuditEvent{Type: AuditBreakGlassConsented, TenantID: grant.TenantID,
			GrantID: grant.ID, Subject: subject, At: now}); err != nil {
			return BreakGlassGrant{}, err
		}
	}
	return grant, nil
}

// authorizeBreakGlassResults checks current access without reading customer data
// or recording a second use. Cached snapshots need the same checks as new reads.
func (s *Service) authorizeBreakGlassResults(ctx context.Context, actor Operator, grantID string) (BreakGlassGrant, error) {
	if err := s.requireOperator(actor); err != nil {
		return BreakGlassGrant{}, err
	}
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return BreakGlassGrant{}, ErrUnlicensed
	}
	grant, err := s.store.BreakGlassGrant(ctx, grantID)
	if err != nil {
		return BreakGlassGrant{}, err
	}
	if grant.OperatorID != actor.ID {
		return BreakGlassGrant{}, ErrBreakGlassWrongOperator
	}
	// Re-checked at USE time, not only when the grant was requested. A
	// delegation revoked after a grant was consented must stop the access it
	// would otherwise still authorise — otherwise revocation only takes effect
	// for operators who had not already asked.
	if err := s.authorize(ctx, actor, grant.TenantID, OpBreakGlass, ClassNone); err != nil {
		return BreakGlassGrant{}, err
	}
	now := s.clock()
	switch state := grant.State(now); state {
	case GrantActive:
	case GrantExpired:
		return BreakGlassGrant{}, ErrBreakGlassExpired
	default:
		return BreakGlassGrant{}, ErrBreakGlassNotConsented
	}
	// A95: the customer's own consent, when its policy asks for it, is the
	// last gate, re-read at use time like the delegation above.
	standing, err := s.tenantConsentStanding(ctx, grant.TenantID, grant.ID)
	if err != nil {
		return BreakGlassGrant{}, err
	}
	standing = standing.atLeast(grant)
	switch {
	case standing.denied:
		return BreakGlassGrant{}, ErrBreakGlassTenantDenied
	case standing.required && standing.approvals < standing.needed:
		return BreakGlassGrant{}, ErrBreakGlassTenantConsentPending
	}
	return grant, nil
}

type tenantConsentStanding struct {
	required  bool
	needed    int
	approvals int
	denied    bool
}

// atLeast applies the stricter of the live rule and the one recorded when the
// grant was requested (C0370).
func (t tenantConsentStanding) atLeast(g BreakGlassGrant) tenantConsentStanding {
	if g.PolicyConsentRequired {
		t.required = true
		if g.PolicyConsentApprovals > t.needed {
			t.needed = g.PolicyConsentApprovals
		}
	}
	return t
}

// tenantConsentStanding resolves the customer's policy and distinct decisions
// for one grant. Without a reader or a policy the customer has no say and the
// two-custodian rule stands alone.
func (s *Service) tenantConsentStanding(ctx context.Context, tenantID, grantID string) (tenantConsentStanding, error) {
	var out tenantConsentStanding
	if s.tenantConsent == nil {
		return out, nil
	}
	policy, err := s.tenantConsent.TenantConsentPolicy(ctx, tenantID)
	if err != nil {
		return out, err
	}
	out.required, out.needed = policy.RequireTenantConsent, policy.Approvals
	if out.required && out.needed <= 0 {
		out.needed = 2
	}
	decisions, err := s.tenantConsent.TenantConsentDecisions(ctx, tenantID, grantID)
	if err != nil {
		return out, err
	}
	seen := map[string]bool{}
	for _, d := range decisions {
		if !d.Approve {
			out.denied = true
			continue
		}
		if !seen[d.Subject] {
			seen[d.Subject] = true
			out.approvals++
		}
	}
	return out, nil
}

func (s *Service) BreakGlassResults(ctx context.Context, actor Operator, grantID string) (TenantSnapshot, error) {
	if err := s.requirePermission(ctx, actor, PermBreakGlassResults); err != nil {
		return TenantSnapshot{}, err
	}
	grant, err := s.authorizeBreakGlassResults(ctx, actor, grantID)
	if err != nil {
		return TenantSnapshot{}, err
	}
	now := s.clock()
	if s.mutations != nil {
		snapshot, err := s.telemetry.TenantSnapshot(ctx, grant.TenantID)
		if err != nil {
			return TenantSnapshot{}, err
		}
		grant.UseCount++
		canonical, emitErr := s.emit(ctx, AuditBreakGlassAccessed, grant.TenantID, AuthorityEvent{Grant: &grant, Snapshot: &snapshot,
			Audit: AuditEvent{Type: AuditBreakGlassAccessed, TenantID: grant.TenantID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, GrantID: grant.ID, At: now}})
		if emitErr != nil {
			return TenantSnapshot{}, emitErr
		}
		if canonical.Snapshot == nil {
			return TenantSnapshot{}, errors.New("provider: canonical break-glass access event has no snapshot")
		}
		return *canonical.Snapshot, nil
	}
	if err := s.record(ctx, AuditEvent{Type: AuditBreakGlassAccessed, TenantID: grant.TenantID,
		OperatorID: actor.ID, OperatorEmail: actor.Email, GrantID: grant.ID, At: now}); err != nil {
		return TenantSnapshot{}, err
	}
	snapshot, err := s.telemetry.TenantSnapshot(ctx, grant.TenantID)
	if err != nil {
		return TenantSnapshot{}, err
	}
	legacy, ok := s.store.(legacyMutableStore)
	if !ok {
		return TenantSnapshot{}, errors.New("provider: production stores require the event mutation sink")
	}
	if err := legacy.IncrementBreakGlassUse(ctx, grant.ID, now); err != nil {
		return TenantSnapshot{}, err
	}
	return snapshot, nil
}

func (s *Service) setTenantStatus(ctx context.Context, actor Operator, tenantID string, status TenantStatus, auditType string) error {
	if err := s.authorizeTenantStatus(ctx, actor, tenantID, status); err != nil {
		return err
	}
	if barrier, ok := s.store.(interface {
		WithCustomerServiceBarrier(context.Context, string, func(context.Context) error) error
	}); ok {
		return barrier.WithCustomerServiceBarrier(ctx, tenantID, func(fenced context.Context) error {
			return s.setTenantStatusUnderServiceBarrier(fenced, actor, tenantID, status, auditType)
		})
	}
	return s.setTenantStatusUnderServiceBarrier(ctx, actor, tenantID, status, auditType)
}

func (s *Service) setTenantStatusUnderServiceBarrier(ctx context.Context, actor Operator, tenantID string, status TenantStatus, auditType string) error {
	if locker, ok := s.store.(interface {
		WithLifecycleMutation(context.Context, func(context.Context) error) error
	}); ok {
		return locker.WithLifecycleMutation(ctx, func(locked context.Context) error {
			return s.setTenantStatusLocked(locked, actor, tenantID, status, auditType)
		})
	}
	return s.setTenantStatusLocked(ctx, actor, tenantID, status, auditType)
}

func (s *Service) authorizeTenantStatus(ctx context.Context, actor Operator, tenantID string, status TenantStatus) error {
	if err := s.requirePermission(ctx, actor, PermTenantsLifecycle); err != nil {
		return err
	}
	// Suspend and offboard are separate grants. Suspend interrupts a live
	// service; offboard DESTROYS. Being trusted with the first is not being
	// trusted with the second, so the operation is derived from the status
	// rather than folded into one "may change status" permission.
	//
	// Every status uses its exact grant; permission to pause is not permission to resume.
	var op Operation
	switch status {
	case TenantOffboarded:
		op = OpOffboard
	case TenantSuspended:
		op = OpSuspend
	case TenantActive:
		op = OpResume
	default:
		// An unknown status is refused rather than mapped to the mildest
		// operation available.
		return fmt.Errorf("%w: no delegable operation corresponds to status %q", ErrForbidden, status)
	}
	class := ClassSuspend
	if op == OpOffboard {
		class = ClassOffboard
	}
	if err := s.authorize(ctx, actor, tenantID, op, class); err != nil {
		return err
	}
	return nil
}

func (s *Service) setTenantStatusLocked(ctx context.Context, actor Operator, tenantID string, status TenantStatus, auditType string) error {
	if err := s.authorizeTenantStatus(ctx, actor, tenantID, status); err != nil {
		return err
	}
	tenant, err := s.store.Tenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if guard, ok := s.store.(interface {
		TenantOffboardPending(context.Context, string) (bool, error)
	}); ok {
		pending, err := guard.TenantOffboardPending(ctx, tenantID)
		if err != nil {
			return err
		}
		if pending {
			return ErrTenantStateConflict
		}
	}
	if tenant.Status == TenantOffboarding || (tenant.Status == TenantOffboarded && status != TenantOffboarded) {
		return ErrTenantStateConflict
	}
	if status == TenantActive && tenant.Status != TenantSuspended {
		return ErrTenantStateConflict
	}
	if status != TenantActive {
		if guard, ok := s.store.(interface {
			RequireCustomerWorkQuiescent(context.Context, string) error
		}); ok {
			if err := guard.RequireCustomerWorkQuiescent(ctx, tenantID); err != nil {
				return err
			}
		}
	}
	now := s.clock()
	tenant.Status, tenant.UpdatedAt = status, now
	if s.mutations != nil {
		_, emitErr := s.emit(ctx, auditType, tenant.ID, AuthorityEvent{Tenant: &tenant,
			Audit: AuditEvent{Type: auditType, TenantID: tenant.ID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, At: now}})
		if emitErr != nil {
			return emitErr
		}
	} else {
		legacy, ok := s.store.(legacyMutableStore)
		if !ok {
			return errors.New("provider: production stores require the event mutation sink")
		}
		tenant, err = legacy.UpdateTenantStatus(ctx, tenantID, status, now)
		if err != nil {
			return err
		}
		if err := s.record(ctx, AuditEvent{Type: auditType, TenantID: tenant.ID,
			OperatorID: actor.ID, OperatorEmail: actor.Email, At: now}); err != nil {
			return err
		}
	}
	if status == TenantOffboarded && s.mutations == nil {
		if revoker, ok := s.delegations.(legacyCustomerRevoker); ok {
			if err := revoker.RevokeAllForCustomer(ctx, tenant.ID); err != nil {
				return fmt.Errorf("provider: customer %s was offboarded but its legacy operator delegations could not be cleared: %w", tenant.ID, err)
			}
		}
	}
	return nil
}

func (s *Service) emit(ctx context.Context, typ, tenantID string, payload AuthorityEvent) (AuthorityEvent, error) {
	key := mutationKeyFromContext(ctx)
	if key == "" {
		return AuthorityEvent{}, operatorInput(errors.New("provider: Idempotency-Key is required for mutations"))
	}
	event, err := s.mutations.Append(ctx, key, typ, tenantID, payload)
	if err != nil {
		return AuthorityEvent{}, err
	}
	var canonical AuthorityEvent
	if err := json.Unmarshal(event.Data, &canonical); err != nil {
		return AuthorityEvent{}, fmt.Errorf("provider: decode canonical %s result: %w", typ, err)
	}
	return canonical, nil
}

func stableGrantID(tenantID, key string) string {
	return "grant-" + uuid.NewSHA1(providerMutationNamespace, []byte(tenantID+"\x00"+strings.TrimSpace(key))).String()
}

// requireMutationLicence is the licence half of every mutation gate; the
// permission half is requirePermission (A90).
func (s *Service) requireMutationLicence() error {
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeOff {
		return ErrUnlicensed
	}
	if s.license.Mode(license.FeatureProviderPlane) == license.ModeReadOnly {
		return ErrReadOnly
	}
	return nil
}

// authorize is the ONE place a customer-scoped provider action is permitted.
//
// Both axes must be satisfied explicitly: the operator must be delegated this
// customer, and delegated this operation on it. Every failure mode — no source
// configured, the source erroring, no grant — refuses. They are deliberately
// indistinguishable to the caller in outcome, because an operator who could
// tell "the delegation service is down" from "you have no grant" could probe
// which customers exist by watching which error they get.
//
// The customer's own provider permissions are checked here too, after the
// delegation passes, so no call site can forget them: class names the kind of
// action (ClassNone for an action the customer's permissions do not govern).
// A refusal is recorded in the customer's history.
func (s *Service) authorize(ctx context.Context, actor Operator, customerID string, op Operation, class PermissionClass) error {
	return s.authorizeClass(ctx, actor, customerID, op, class, true)
}

// authorizeQuiet is authorize for a caller that filters a list by it: a refusal
// hides the entry and is not recorded once per entry.
func (s *Service) authorizeQuiet(ctx context.Context, actor Operator, customerID string, op Operation, class PermissionClass) error {
	return s.authorizeClass(ctx, actor, customerID, op, class, false)
}

func (s *Service) authorizeClass(ctx context.Context, actor Operator, customerID string, op Operation, class PermissionClass, record bool) error {
	if err := s.authorizeDelegation(ctx, actor, customerID, op); err != nil {
		return err
	}
	return s.checkCustomerPermission(ctx, actor, customerID, class, record)
}

func (s *Service) authorizeDelegation(ctx context.Context, actor Operator, customerID string, op Operation) error {
	// A grant says which customer; it never stands in for the strength of the sign-in.
	if err := s.requireOperator(actor); err != nil {
		return err
	}
	if s.delegations == nil {
		return fmt.Errorf("%w: no delegation source is configured, so no operator may act on any "+
			"customer. Reading an absent delegation source as \"everything is permitted\" is how one "+
			"customer's operator reaches into another's tenancy", ErrForbidden)
	}
	set, err := s.delegations.Delegations(ctx)
	if err != nil {
		// Fail closed on a read failure. Serving on an unreadable grant table
		// would mean the plane is widest exactly when it is least healthy.
		return fmt.Errorf("%w: delegations could not be read, so the action is refused", ErrForbidden)
	}
	if err := set.Authorize(actor, customerID, op); err != nil {
		return fmt.Errorf("%w: %s", ErrForbidden, err.Error())
	}
	return nil
}

func (s *Service) requireOperator(actor Operator) error {
	if actor.ID == "" || !actor.MFA {
		return ErrForbidden
	}
	if actor.Role == "" {
		return ErrForbidden
	}
	return nil
}

func (s *Service) record(ctx context.Context, event AuditEvent) error {
	if event.At.IsZero() {
		event.At = s.clock()
	}
	return s.audit.RecordProviderAudit(ctx, event)
}

type noopAudit struct{}

func (noopAudit) RecordProviderAudit(context.Context, AuditEvent) error { return nil }

type emptyTelemetry struct{}

func (emptyTelemetry) TenantSnapshot(_ context.Context, tenantID string) (TenantSnapshot, error) {
	return TenantSnapshot{TenantID: tenantID, Health: "unknown"}, nil
}

type eventLogAudit struct {
	log *events.Log
}

// NewEventLogAuditSink records provider audit events into the immutable event log.
func NewEventLogAuditSink(log *events.Log) AuditSink {
	if log == nil {
		return noopAudit{}
	}
	return eventLogAudit{log: log}
}

func (s eventLogAudit) RecordProviderAudit(ctx context.Context, event AuditEvent) error {
	payload, err := json.Marshal(event)
	if err != nil {
		return err
	}
	_, err = s.log.Append(ctx, events.Event{Type: event.Type, TenantID: providerAuditTenant, Data: payload})
	return err
}
