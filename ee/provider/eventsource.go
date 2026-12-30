// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/billing"
	"trstctl.com/trstctl/internal/eventprivacy"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventspec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	corestore "trstctl.com/trstctl/internal/store"
)

const (
	EventDelegationGranted  = "provider.delegation.granted"
	EventDelegationRevoked  = "provider.delegation.revoked"
	EventOperatorUpserted   = "provider.operator.upserted"
	EventOperatorOffboarded = "provider.operator.offboarded"
	// EventOperatorRoleRevoked records an operator losing its Provider role
	// to a SCIM group push (A221); identity and active state stay.
	EventOperatorRoleRevoked = "provider.operator.role_revoked"
	EventTenantQuotaSet      = "provider.tenant.quota.set"
	EventTenantBrandSet      = "provider.tenant.brand.set"
)

var (
	// ErrMutationConflict means one stable mutation key named two different
	// authenticated commands. Replaying the first command or running the second
	// would both be unsafe, so the mutation is refused before projection.
	ErrMutationConflict = errors.New("provider: idempotency key was already used for a different mutation")
	// ErrMutationPersistence marks event-commit or projection failures after
	// transport validation. The HTTP layer returns 500 and leaves the durable
	// idempotency claim replayable instead of caching the failure as a 4xx.
	ErrMutationPersistence = errors.New("provider: durable mutation did not converge")
	// ErrBrandDomainConflict is a stable, safe refusal. A customer cannot claim
	// a hostname already assigned to another customer.
	ErrBrandDomainConflict   = errors.New("provider: custom domain is already assigned to another customer")
	ErrBrandRevisionConflict = errors.New("provider: brand changed since it was read; reload the customer's current brand before saving")

	providerMutationNamespace = uuid.NewSHA1(uuid.NameSpaceURL, []byte("trstctl.com/provider/mutation"))
)

// DelegationMutation is the exact authority row created or removed by a
// provider delegation event. One operation is one row so revoking suspend
// authority cannot accidentally revoke read authority with it.
type DelegationMutation struct {
	OperatorID string    `json:"operator_id"`
	CustomerID string    `json:"customer_id"`
	Operation  Operation `json:"operation"`
	GrantedBy  string    `json:"granted_by,omitempty"`
	Source     string    `json:"source,omitempty"`
	ExpiresAt  time.Time `json:"expires_at,omitempty"`
}

// AuthorityEvent is the version-1 result envelope for every Provider authority
// mutation. The event type selects exactly one state member; Audit is the who,
// what, when, and why view of that SAME immutable event. There is no second
// best-effort audit append that can disagree with the business state.
type AuthorityEvent struct {
	Tenant                *Tenant               `json:"tenant,omitempty"`
	Operator              *OperatorIdentity     `json:"operator,omitempty"`
	Delegation            *DelegationMutation   `json:"delegation,omitempty"`
	Delegations           []DelegationMutation  `json:"delegations,omitempty"`
	Quota                 *billing.Quota        `json:"quota,omitempty"`
	Brand                 *TenantBrand          `json:"brand,omitempty"`
	BrandExpectedRevision *string               `json:"brand_expected_revision,omitempty"`
	BrandTokenOverrides   map[string]string     `json:"brand_token_overrides,omitempty"`
	Grant                 *BreakGlassGrant      `json:"break_glass_grant,omitempty"`
	Snapshot              *TenantSnapshot       `json:"tenant_snapshot,omitempty"`
	Drill                 *IsolationDrillReport `json:"isolation_drill,omitempty"`
	Role                  *ProviderRole         `json:"role,omitempty"`
	EffectiveAt           time.Time             `json:"effective_at,omitempty"`
	RequestBinding        string                `json:"request_binding,omitempty"`
	SCIMRequestBaseKey    string                `json:"scim_request_base_key,omitempty"`
	SCIMRequestRevision   string                `json:"scim_request_revision,omitempty"`
	Erasure               *TenantErasureRequest `json:"erasure,omitempty"`
	Template              *TenantTemplate       `json:"template,omitempty"`
	TemplateApplication   *TemplateApplication  `json:"template_application,omitempty"`
	BillingCompany        *BillingCompany       `json:"billing_company,omitempty"`
	DNSName               *DNSNameChange        `json:"dns_name,omitempty"`
	SignIn                *SignInChange         `json:"sign_in,omitempty"`
	Audit                 AuditEvent            `json:"audit"`
}

// MutationSink is the command-side boundary used by Service. Production wires
// EventMutationSink; tests may supply a deterministic recorder.
type MutationSink interface {
	Append(context.Context, string, string, string, AuthorityEvent) (eventspec.Event, error)
}

type mutationKeyContext struct{}
type mutationBindingContext struct{}
type authorityBootstrapCaptureContext struct{}

// ContextWithMutationKey carries the transport's required Idempotency-Key to
// the provider command side. It stays out of payload structs so a caller cannot
// replace it through JSON.
func ContextWithMutationKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, mutationKeyContext{}, strings.TrimSpace(key))
}

func mutationKeyFromContext(ctx context.Context) string {
	key, _ := ctx.Value(mutationKeyContext{}).(string)
	return strings.TrimSpace(key)
}

func contextWithMutationBinding(ctx context.Context, binding string) context.Context {
	return context.WithValue(ctx, mutationBindingContext{}, strings.TrimSpace(binding))
}

func mutationBindingFromContext(ctx context.Context) string {
	binding, _ := ctx.Value(mutationBindingContext{}).(string)
	return strings.TrimSpace(binding)
}

// AuthorityRuntime is the one production object graph shared by inline
// mutations, boot replay, and the live event tail.
type AuthorityRuntime struct {
	Projection        *AuthorityProjection
	Mutations         *EventMutationSink
	ProjectionOptions []projections.Option
}

func NewAuthorityRuntime(st *corestore.Store, log *events.Log) *AuthorityRuntime {
	projection := NewAuthorityProjection(st)
	projection.log = log
	return &AuthorityRuntime{
		Projection:        projection,
		Mutations:         NewEventMutationSink(log, projection),
		ProjectionOptions: []projections.Option{projections.WithEventProjection(projection)},
	}
}

// EventMutationSink appends the immutable result first, then updates the
// relational view through the same projection used by replay. If projection
// fails after append, the caller sees an error but the source event remains;
// startup replay or an identical retry completes the view without another
// event.
type EventMutationSink struct {
	log        *events.Log
	projection *AuthorityProjection
}

func NewEventMutationSink(log *events.Log, projection *AuthorityProjection) *EventMutationSink {
	return &EventMutationSink{log: log, projection: projection}
}

// TemplateRegistration returns the current core registration's retained
// authority. A Provider template may use a managed customer registered by the
// configured Provider, or an ordinary customer registered by a Provider
// operator through the template command's exact idempotency receipt.
func (s *EventMutationSink) TemplateRegistration(ctx context.Context, tenantID, name, providerTenantID string) (bool, bool, events.Actor, error) {
	if s == nil || s.log == nil || s.projection == nil || s.projection.store == nil {
		return false, false, events.Actor{}, errors.New("provider: core registration verifier is not configured")
	}
	core, err := s.projection.store.GetTenant(ctx, tenantID)
	if corestore.IsNotFound(err) {
		return false, false, events.Actor{}, nil
	}
	if err != nil {
		return false, false, events.Actor{}, err
	}
	if core.Name != name {
		return true, false, events.Actor{}, ErrTenantStateConflict
	}
	authority, err := orchestrator.ResolveLiveTenantRegistrationAuthority(ctx, s.log, s.projection.store, tenantID)
	if err != nil {
		return true, false, events.Actor{}, fmt.Errorf("%w: core registration cannot be verified: %v", ErrTenantStateConflict, err)
	}
	registration, found, err := s.log.EventAtSequence(ctx, authority.EventSequence)
	if err != nil {
		return true, false, events.Actor{}, err
	}
	if !found || registration.ID != authority.EventID || registration.Type != projections.EventTenantRegistered || registration.TenantID != tenantID {
		return true, false, events.Actor{}, ErrTenantStateConflict
	}
	var payload projections.ManagedTenantRegistered
	if err := json.Unmarshal(registration.Data, &payload); err != nil || payload.Name != name {
		return true, false, events.Actor{}, ErrTenantStateConflict
	}
	if core.Managed {
		if providerTenantID == "" || core.ProviderTenantID != providerTenantID ||
			!payload.ManagedOffering.Enabled || payload.ManagedOffering.ProviderTenantID != providerTenantID {
			return true, true, events.Actor{}, ErrTenantStateConflict
		}
		return true, true, events.Actor{}, nil
	}
	if registration.Actor == nil || !strings.HasPrefix(registration.Actor.Subject, "provider:") {
		return true, false, events.Actor{}, ErrTenantStateConflict
	}
	providerRole := false
	for _, role := range registration.Actor.Roles {
		if strings.HasPrefix(role, "provider:") {
			providerRole = true
			break
		}
	}
	if !providerRole {
		return true, false, events.Actor{}, ErrTenantStateConflict
	}
	return true, false, *registration.Actor, nil
}

// Append records one stable-keyed provider mutation and synchronously projects
// it for read-your-write API behavior. The event ID depends only on tenant and
// raw idempotency key: reusing a key for another route reaches the canonical
// first event and the byte-for-byte command comparison returns a conflict.
func (s *EventMutationSink) Append(
	ctx context.Context,
	idempotencyKey string,
	typ string,
	tenantID string,
	payload AuthorityEvent,
) (eventspec.Event, error) {
	if s == nil || s.log == nil || s.projection == nil || s.projection.store == nil {
		return eventspec.Event{}, errors.New("provider: durable event mutation sink is not configured")
	}
	if capture, _ := ctx.Value(authorityBootstrapCaptureContext{}).(bool); capture {
		return s.appendLocked(ctx, idempotencyKey, typ, tenantID, payload, false)
	}
	var canonical eventspec.Event
	err := withAuthorityFence(ctx, s.projection.store, func(ctx context.Context) error {
		var err error
		canonical, err = s.appendLocked(ctx, idempotencyKey, typ, tenantID, payload, true)
		return err
	})
	return canonical, err
}

// withMutationFence holds the authority fence across fn, so a caller's
// checks and the append inside fn are one ordered step (LS-1-L2); the
// append joins the fence its context already holds.
func (s *EventMutationSink) withMutationFence(ctx context.Context, fn func(context.Context) error) error {
	if s == nil || s.projection == nil || s.projection.store == nil {
		return fn(ctx)
	}
	if capture, _ := ctx.Value(authorityBootstrapCaptureContext{}).(bool); capture {
		return fn(ctx)
	}
	return withAuthorityFence(ctx, s.projection.store, fn)
}

// HasMutationReceipt reports whether the retained log already owns this
// customer's idempotency key. The normal append path checks its type and
// request binding before returning the canonical result.
func (s *EventMutationSink) HasMutationReceipt(ctx context.Context, tenantID, key string) (bool, error) {
	if s == nil || s.log == nil {
		return false, errors.New("provider: durable event mutation sink is not configured")
	}
	eventID := uuid.NewSHA1(providerMutationNamespace, []byte(tenantID+"\x00"+strings.TrimSpace(key))).String()
	_, found, err := s.log.EventByID(ctx, eventID)
	return found, err
}

// The deployment projection lock orders concurrent Provider append/apply pairs
// with bootstrap/rebuild. A source append can still survive a process crash;
// completion receipts and ordered recovery handle that missing projection.
func (s *EventMutationSink) appendLocked(ctx context.Context, idempotencyKey, typ, tenantID string, payload AuthorityEvent, project bool) (eventspec.Event, error) {
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	tenantID = strings.TrimSpace(tenantID)
	if idempotencyKey == "" || tenantID == "" || strings.TrimSpace(typ) == "" {
		return eventspec.Event{}, errors.New("provider: mutation requires idempotency key, tenant, and event type")
	}
	if payload.Audit.Type == "" {
		payload.Audit.Type = typ
	}
	if payload.Audit.TenantID == "" {
		payload.Audit.TenantID = tenantID
	}
	if payload.RequestBinding == "" {
		payload.RequestBinding = mutationBindingFromContext(ctx)
	}
	if strings.HasPrefix(idempotencyKey, "scim:auto:") && payload.Operator != nil {
		// A body hash alone describes the request, not the state it changes.
		// The latest projected event is a durable revision. If that event came
		// from this same request, reuse its prior revision so a retry replays.
		// Otherwise the same IdP request is a fresh decision after a change.
		current, err := NewPGAccessStore(s.projection.store).ResolveOperator(ctx, payload.Operator.ID)
		if err != nil && !errors.Is(err, ErrNotFound) {
			return eventspec.Event{}, fmt.Errorf("%w: read SCIM operator revision: %v", ErrMutationPersistence, err)
		}
		revision := current.RevisionEventID
		if revision != "" {
			previous, found, err := s.log.EventByID(ctx, revision)
			if err != nil {
				return eventspec.Event{}, fmt.Errorf("%w: read SCIM revision event: %v", ErrMutationPersistence, err)
			}
			if found && previous.Type == typ && previous.TenantID == tenantID {
				var prior AuthorityEvent
				if json.Unmarshal(previous.Data, &prior) == nil && prior.Operator != nil &&
					prior.Operator.ID == payload.Operator.ID && prior.SCIMRequestBaseKey == idempotencyKey &&
					prior.RequestBinding == payload.RequestBinding {
					revision = prior.SCIMRequestRevision
				}
			}
		}
		payload.SCIMRequestBaseKey = idempotencyKey
		payload.SCIMRequestRevision = revision
		idempotencyKey += "\x00revision=" + revision
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return eventspec.Event{}, fmt.Errorf("provider: encode %s: %w", typ, err)
	}
	eventID := uuid.NewSHA1(providerMutationNamespace, []byte(tenantID+"\x00"+idempotencyKey)).String()
	eventTime := payload.EffectiveAt
	if eventTime.IsZero() {
		eventTime = payload.Audit.At
	}
	wanted := events.Event{ID: eventID, Type: typ, TenantID: tenantID, Time: eventTime, Data: data}
	if typ == AuditTenantSuspended {
		// The customer service barrier surrounds this append. Persist denial
		// authority before a broker ACK can outlive its SQL projection.
		wanted.Time = wanted.Time.UTC().Truncate(time.Microsecond)
		wanted.SchemaVersion = events.DefaultSchemaVersion
		if actor, ok := events.ActorFromContext(ctx); ok {
			wanted.Actor = &actor
		}
		retained, found, err := s.log.EventByID(ctx, eventID)
		if err != nil {
			return eventspec.Event{}, fmt.Errorf("%w: find suspension command: %v", ErrMutationPersistence, err)
		}
		if found {
			if !sameSuspendRequest(retained, wanted, payload.RequestBinding) {
				return eventspec.Event{}, ErrMutationConflict
			}
			wanted = retained
		} else {
			claim, err := s.projection.store.ClaimProviderSuspendCommand(ctx, wanted)
			if errors.Is(err, corestore.ErrIdempotencyConflict) {
				return eventspec.Event{}, ErrMutationConflict
			}
			if err != nil {
				return eventspec.Event{}, fmt.Errorf("%w: claim suspension: %v", ErrMutationPersistence, err)
			}
			if claim.Status != "pending" || !sameSuspendRequest(claim.Event, wanted, payload.RequestBinding) {
				return eventspec.Event{}, ErrMutationConflict
			}
			wanted = claim.Event
		}
	}
	if typ == EventTenantBrandSet && payload.Brand != nil {
		// A stable-key retry must return its original outcome even when the
		// hostname changed owners later. Look up retained history before testing
		// the present claim; JetStream's duplicate window alone is finite.
		_, found, err := s.log.EventByID(ctx, eventID)
		if err != nil {
			return eventspec.Event{}, fmt.Errorf("%w: find brand command: %v", ErrMutationPersistence, err)
		}
		if !found {
			if payload.BrandExpectedRevision != nil {
				current, err := brandProjectionRevision(ctx, s.projection.store.SystemPool(), tenantID)
				if err != nil {
					return eventspec.Event{}, fmt.Errorf("%w: read brand revision: %v", ErrMutationPersistence, err)
				}
				if current != *payload.BrandExpectedRevision {
					return eventspec.Event{}, ErrBrandRevisionConflict
				}
			}
			claimed, err := brandDomainClaimed(ctx, s.projection.store.SystemPool(), payload.Brand.CustomDomain, tenantID)
			if err != nil {
				return eventspec.Event{}, fmt.Errorf("%w: check custom-domain ownership: %v", ErrMutationPersistence, err)
			}
			if claimed {
				return eventspec.Event{}, ErrBrandDomainConflict
			}
		}
	}
	var canonical events.Event
	if strings.HasPrefix(idempotencyKey, "scim:") {
		// JetStream's duplicate window is finite. Retained event history, not
		// a broker dedupe interval, owns an explicit or derived SCIM key.
		retained, found, err := s.log.EventByID(ctx, eventID)
		if err != nil {
			return eventspec.Event{}, fmt.Errorf("%w: find SCIM command: %v", ErrMutationPersistence, err)
		}
		if found {
			var prior AuthorityEvent
			if payload.RequestBinding == "" || json.Unmarshal(retained.Data, &prior) != nil ||
				prior.RequestBinding != payload.RequestBinding {
				return eventspec.Event{}, ErrMutationConflict
			}
			canonical = retained
		}
	}
	if canonical.ID == "" {
		// The customer's history shows who of the provider acted, not an empty actor.
		if _, named := events.ActorFromContext(ctx); !named && wanted.Actor == nil && payload.Audit.OperatorEmail != "" && namesProviderActor(typ) {
			wanted.Actor = &events.Actor{Subject: payload.Audit.OperatorEmail + " (provider)"}
		}
		canonical, err = s.log.Append(ctx, wanted)
		if err != nil {
			return eventspec.Event{}, fmt.Errorf("%w: append %s: %v", ErrMutationPersistence, typ, err)
		}
	}
	if canonical.ID != wanted.ID || canonical.Type != wanted.Type || canonical.TenantID != wanted.TenantID {
		return eventspec.Event{}, ErrMutationConflict
	}
	if !bytes.Equal(canonical.Data, wanted.Data) {
		var prior AuthorityEvent
		if payload.RequestBinding == "" || json.Unmarshal(canonical.Data, &prior) != nil ||
			prior.RequestBinding != payload.RequestBinding {
			return eventspec.Event{}, ErrMutationConflict
		}
	}
	if project {
		err := s.projection.Apply(ctx, canonical)
		if errors.Is(err, ErrAuthorityRebuildRequired) {
			err = s.projection.recoverOrdered(ctx, s.log)
			if err == nil {
				err = s.projection.Apply(ctx, canonical)
			}
		}
		if err != nil {
			return eventspec.Event{}, fmt.Errorf("%w: project %s: %w", ErrMutationPersistence, typ, err)
		}
		if typ == EventTenantBrandSet {
			outcome, err := s.projection.brandOutcome(ctx, canonical.ID)
			if err != nil {
				return eventspec.Event{}, fmt.Errorf("%w: read brand outcome: %v", ErrMutationPersistence, err)
			}
			if outcome == "rejected_domain" {
				return eventspec.Event{}, ErrBrandDomainConflict
			}
			if outcome == "rejected_revision" {
				return eventspec.Event{}, ErrBrandRevisionConflict
			}
		}
	}
	return canonical, nil
}

func sameSuspendRequest(canonical, wanted events.Event, binding string) bool {
	if canonical.ID != wanted.ID || canonical.Type != wanted.Type ||
		canonical.TenantID != wanted.TenantID ||
		canonical.SchemaVersion != events.DefaultSchemaVersion {
		return false
	}
	if binding == "" {
		return bytes.Equal(canonical.Data, wanted.Data) &&
			reflect.DeepEqual(canonical.Actor, wanted.Actor)
	}
	var prior, proposed AuthorityEvent
	return json.Unmarshal(canonical.Data, &prior) == nil &&
		json.Unmarshal(wanted.Data, &proposed) == nil &&
		prior.RequestBinding == binding && prior.Audit.OperatorID != "" &&
		prior.Audit.OperatorID == proposed.Audit.OperatorID
}

type brandDomainQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func brandProjectionRevision(ctx context.Context, query brandDomainQuerier, tenantID string) (string, error) {
	var revision string
	//trstctl:system-query — exact customer brand revision for serialized Provider compare-and-set.
	err := query.QueryRow(ctx, `SELECT revision FROM tenant_branding WHERE tenant_id = $1`, tenantID).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return "0", nil
	}
	return revision, err
}

func brandDomainClaimed(ctx context.Context, query brandDomainQuerier, domain, tenantID string) (bool, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false, nil
	}
	var owner string
	//trstctl:system-query — a custom hostname is globally unique across customer tenants.
	err := query.QueryRow(ctx, `SELECT tenant_id::text FROM tenant_branding
		WHERE custom_domain = $1 AND tenant_id <> $2`, domain, tenantID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (p *AuthorityProjection) brandOutcome(ctx context.Context, eventID string) (string, error) {
	var outcome string
	//trstctl:system-query — this fixed Provider authority partition records the exact event outcome.
	err := p.store.SystemPool().QueryRow(ctx, `SELECT outcome FROM provider_authority_projection_receipts
		WHERE tenant_id = $1 AND event_id = $2`, providerAuthorityTenant, eventID).Scan(&outcome)
	return outcome, err
}

// AuthorityProjection owns the six PostgreSQL views of Provider authority.
// It is registered through core's feature-neutral EventProjection seam, keeping
// core free of EE imports while making normal startup and explicit replay
// rebuild the licensed views from the same log.
type AuthorityProjection struct {
	store *corestore.Store
	log   *events.Log

	// applyHook is a package-private crash seam. Production leaves it nil.
	applyHook func(context.Context, events.Event) error
}

func NewAuthorityProjection(st *corestore.Store) *AuthorityProjection {
	return &AuthorityProjection{store: st}
}

func (p *AuthorityProjection) Name() string { return "provider.authority" }

func (p *AuthorityProjection) ReplayWatermark() uint64 {
	// Inline application can overtake an unrelated event in the tail. Only a
	// durable per-event receipt proves completion; a process high-water mark
	// must never cause core to skip an event that this projection has not applied.
	return 0
}

// ProjectsTenantLifecycle opts into the core command's existing transaction.
// A customer erase and revocation of its Provider grants must commit together.
func (*AuthorityProjection) ProjectsTenantLifecycle() {}

// ReplayTenantLifecycleTx folds only Provider views. Core tables may already
// represent a later registration during extension catch-up.
func (p *AuthorityProjection) ReplayTenantLifecycleTx(ctx context.Context, tx pgx.Tx, event events.Event) error {
	return p.ApplyTx(ctx, tx, event)
}

// Reset erases only derived provider views. The immutable event history is not
// touched. SystemPool is deliberate: this projection rebuilds every customer's
// view before any one tenant context exists.
func (p *AuthorityProjection) Reset(ctx context.Context) error {
	if p == nil || p.store == nil {
		return errors.New("provider: authority projection store is not configured")
	}
	tx, err := p.store.SystemPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.ResetTx(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResetTx joins core's atomic full-rebuild transaction. It is also used by
// Reset through a short system-pool transaction for boot replay.
func (p *AuthorityProjection) ResetTx(ctx context.Context, tx pgx.Tx) error {
	if p == nil || p.store == nil {
		return errors.New("provider: authority projection store is not configured")
	}
	if err := lockAuthorityProjectionTx(ctx, tx); err != nil {
		return err
	}
	for _, statement := range []string{
		//trstctl:system-query — completion receipts are derived and reset atomically with the Provider views they prove.
		`DELETE FROM provider_authority_projection_receipts WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — grant episodes are rebuilt from immutable authority events, including every revoke and regrant.
		`DELETE FROM provider_operator_grant_episodes WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — edition projection reset rebuilds every provider customer before a tenant is selected; each table remains tenant-filtered on normal reads.
		`DELETE FROM provider_operator_delegations WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — the fixed Provider authority tenant is restored only from immutable Provider events.
		`DELETE FROM provider_operators WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — custom Provider roles are rebuilt from their immutable definition events (A90).
		`DELETE FROM provider_roles WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — same full-replay reset; this is a trusted projection writer, never a tenant route.
		`DELETE FROM provider_breakglass_grants`,
		//trstctl:system-query — same full-replay reset; the replay restores tenant_id on every row.
		`DELETE FROM provider_tenant_quotas`,
		//trstctl:system-query — same full-replay reset; the replay restores tenant_id on every row.
		`DELETE FROM tenant_branding`,
		//trstctl:system-query — tenant templates are rebuilt from their immutable version events.
		`DELETE FROM provider_tenant_templates WHERE tenant_id = '` + providerAuthorityTenant + `'`,
		//trstctl:system-query — same full-replay reset; the replay restores tenant_id on every binding.
		`DELETE FROM provider_tenant_template_bindings`,
		//trstctl:system-query — same full-replay reset; the replay restores each customer's billing company mapping (MSP-2).
		`DELETE FROM provider_billing_companies`,
		//trstctl:system-query — same full-replay reset; the replay restores each customer's recorded DNS names.
		`DELETE FROM provider_dns_names`,
		//trstctl:system-query — same full-replay reset; the replay restores each customer's recorded sign-in.
		`DELETE FROM provider_sign_in`,
		//trstctl:system-query — same full-replay reset of the provider-global registry.
		`DELETE FROM provider_tenants`,
	} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			return err
		}
	}
	//trstctl:system-query — only a reset joined to ordered replay clears the fixed Provider upgrade barrier.
	if _, err := tx.Exec(ctx, `INSERT INTO provider_authority_projection_state (tenant_id, needs_rebuild)
		VALUES ($1, false) ON CONFLICT (tenant_id) DO UPDATE SET needs_rebuild = false`, providerAuthorityTenant); err != nil {
		return err
	}
	return nil
}

func (p *AuthorityProjection) Apply(ctx context.Context, event eventspec.Event) error {
	if p == nil || p.store == nil {
		return errors.New("provider: authority projection store is not configured")
	}
	err := p.applyOne(ctx, event)
	if errors.Is(err, ErrAuthorityRebuildRequired) && p.log != nil {
		// The live tail can encounter an older event whose inline application
		// crashed. Release its failed transaction before atomically recovering
		// the retained prefix; never skip an event on a process watermark.
		if err := p.recoverOrdered(ctx, p.log); err != nil {
			return err
		}
		return p.applyOne(ctx, event)
	}
	return err
}

func (p *AuthorityProjection) applyOne(ctx context.Context, event eventspec.Event) error {
	tx, err := p.store.SystemPool().Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := p.ApplyTx(ctx, tx, event); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ApplyTx folds one event using the caller's transaction. Rebuild uses this to
// keep EE and core projections all-or-nothing; normal inline/tail application
// reaches it through Apply's short system-pool transaction.
func (p *AuthorityProjection) ApplyTx(ctx context.Context, tx pgx.Tx, event eventspec.Event) error {
	return p.applyTx(ctx, tx, event, false)
}

func (p *AuthorityProjection) applyTx(ctx context.Context, tx pgx.Tx, event eventspec.Event, retainedHistory bool) error {
	if p == nil || p.store == nil {
		return errors.New("provider: authority projection store is not configured")
	}
	if p.applyHook != nil {
		if err := p.applyHook(ctx, event); err != nil {
			return err
		}
	}
	if event.Type == projections.EventTenantRegistered {
		// Core registration neither provisions a Provider customer nor grants
		// its operators authority. Do not expose transaction-local progress.
		return nil
	}
	coreOffboard := event.Type == projections.EventTenantOffboarded
	if !providerAuthorityEvent(event.Type) && !coreOffboard {
		return nil
	}
	confirmation := event.Type == AuditTenantErasureCompleted && event.SchemaVersion == 2
	if !confirmation && event.SchemaVersion != 0 && event.SchemaVersion != eventspec.DefaultSchemaVersion {
		return fmt.Errorf("provider: unsupported %s schema version %d", event.Type, event.SchemaVersion)
	}
	var payload AuthorityEvent
	if event.SensitiveErased {
		// Only a pinned replay through the log's verified custody reader can
		// supply this view. A caller-provided missing payload proves nothing.
		if !retainedHistory || event.Protection == nil || len(event.Data) != 0 || event.Actor != nil || confirmation {
			return ErrMutationConflict
		}
		if !coreOffboard {
			// The protected customer's details have been destroyed. Its core
			// offboard below still removes grants recorded before protection.
			return nil
		}
	} else if err := json.Unmarshal(event.Data, &payload); err != nil {
		return fmt.Errorf("provider: decode %s: %w", event.Type, err)
	}
	// Legacy provider events were audit-only payloads appended after a direct
	// table mutation. They cannot rebuild state, but they must not brick an
	// upgraded deployment. Bootstrap emits complete result events before this
	// projection is registered; audit-only history is therefore ignored here.
	if !confirmation && !coreOffboard && !payload.hasState() {
		return nil
	}
	if coreOffboard {
		// Core deletion is part of the same immutable history. Ignoring it
		// during Provider-only recovery would restore the customer views and
		// authority from earlier Provider events. This does not reinterpret
		// legacy provider.tenant_offboard events as core deletion commands.
		if err := projections.ValidateSchemaVersion(event); err != nil {
			return err
		}
		if _, err := uuid.Parse(event.TenantID); err != nil {
			return fmt.Errorf("provider: core tenant offboard has invalid tenant id: %w", err)
		}
		if !event.SensitiveErased {
			var deletion struct {
				RowsDeleted int `json:"rows_deleted"`
			}
			if err := json.Unmarshal(event.Data, &deletion); err != nil {
				return fmt.Errorf("provider: decode core tenant offboard: %w", err)
			}
		}
	} else if confirmation {
		if _, _, err := eventprivacy.ParseOffboardConfirmation(event); err != nil {
			return err
		}
	} else {
		if err := validateAuthorityEvent(event, payload); err != nil {
			return err
		}
	}
	apply := func() error {
		if err := lockAuthorityProjectionTx(ctx, tx); err != nil {
			return err
		}
		digest, err := authorityReceiptDigest(event)
		if err != nil {
			return err
		}
		completed, err := authorityEventCompletedTx(ctx, tx, event, digest)
		if err != nil || completed {
			return err
		}
		if payload.Tenant != nil && !coreOffboard {
			if err := p.store.TryTenantLifecycleCommitTx(ctx, tx, event.TenantID); err != nil {
				return err
			}
			if payload.Tenant.Status != TenantActive {
				if err := p.store.RequireTenantAgentWorkQuiescentTx(ctx, tx, event.TenantID); err != nil {
					return err
				}
			}
		}
		outcome := "applied"
		if event.Type == EventTenantBrandSet && payload.Brand != nil {
			if payload.BrandExpectedRevision != nil {
				current, err := brandProjectionRevision(ctx, tx, event.TenantID)
				if err != nil {
					return err
				}
				if current != *payload.BrandExpectedRevision {
					outcome = "rejected_revision"
				}
			}
			claimed, err := brandDomainClaimed(ctx, tx, payload.Brand.CustomDomain, event.TenantID)
			if err != nil {
				return err
			}
			if claimed && outcome == "applied" {
				// Earlier releases appended the command before the domain index
				// refused its projection. Retain that immutable attempt, but do
				// not let it brick every subsequent restart or seize the host.
				outcome = "rejected_domain"
			}
		}
		if outcome == "applied" {
			if err := applyAuthorityEventTx(ctx, tx, event, payload); err != nil {
				return err
			}
			if event.Type == AuditTenantSuspended {
				if err := p.store.CompleteProviderSuspendCommandTx(ctx, tx, event); err != nil {
					return err
				}
			}
			if event.Type == AuditTenantResumed {
				if err := p.store.ReleaseProviderSuspendCommandTx(ctx, tx, event.TenantID, event.ID, event.Sequence); err != nil {
					return err
				}
			}
		}
		return recordAuthorityCompletionTx(ctx, tx, event, digest, outcome)
	}
	if coreOffboard || event.Type == AuditUnregisteredTenantOffboarded {
		// Core calls under the customer's RLS context. Retain that role and
		// transaction; explicitly scope the fixed Provider partition and then
		// restore the caller's settings. No separate connection or commit.
		return withProviderLifecycleScopeTx(ctx, tx, apply)
	}
	if err := apply(); err != nil {
		return err
	}
	return nil
}

func (p AuthorityEvent) hasState() bool {
	return p.Tenant != nil || p.Operator != nil || p.Role != nil || p.Delegation != nil || len(p.Delegations) > 0 ||
		p.Quota != nil || p.Brand != nil || p.Grant != nil || p.Template != nil || p.TemplateApplication != nil ||
		p.BillingCompany != nil || p.DNSName != nil || p.SignIn != nil
}

func authorityEventTime(event eventspec.Event, payload AuthorityEvent) time.Time {
	if !payload.EffectiveAt.IsZero() {
		return payload.EffectiveAt.UTC()
	}
	if !payload.Audit.At.IsZero() {
		return payload.Audit.At.UTC()
	}
	return event.Time.UTC()
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// The same list drives authority validation and the operator activity index.
// Adding a new authority event therefore cannot silently disappear from the
// activity view while it remains effective in the serving projection.
var providerAuthorityEventTypes = []string{
	AuditTenantProvisioned, AuditTenantSuspended, AuditTenantResumed, AuditTenantOffboarded,
	AuditTenantErasureRequested, AuditUnregisteredTenantOffboarded,
	AuditTenantErasureFailed, AuditTenantErasureCompleted,
	EventOperatorUpserted, EventOperatorOffboarded, EventOperatorRoleRevoked, EventRoleUpserted, EventRoleDeleted,
	EventDelegationGranted, EventDelegationRevoked, EventTenantQuotaSet, EventTenantBrandSet,
	AuditBreakGlassRequested, AuditBreakGlassConsented, AuditBreakGlassDenied,
	AuditBreakGlassWithdrawn, AuditBreakGlassAccessed,
	EventTemplateRecorded, EventTenantTemplateApplied,
	EventTenantBillingCompanySet, EventTenantBillingCompanyCleared,
	AuditProviderActionRefused, AuditProviderTenantRead, AuditProviderWorkOpened, AuditBreakGlassEnded,
	EventDNSNamePermitted, EventDNSNameRequested, EventDNSNameWithdrawn, EventDNSNameProofChecked,
	EventSignInSaved, EventSignInTested, EventSignInSwitchedOn, EventSignInSwitchedOff, EventSignInUsed,
}

var providerAuthorityEventSet = func() map[string]struct{} {
	set := make(map[string]struct{}, len(providerAuthorityEventTypes))
	for _, eventType := range providerAuthorityEventTypes {
		set[eventType] = struct{}{}
	}
	return set
}()

func providerAuthorityEvent(typ string) bool {
	_, ok := providerAuthorityEventSet[typ]
	return ok
}

func validateAuthorityEvent(event eventspec.Event, payload AuthorityEvent) error {
	if event.Type == AuditBreakGlassWithdrawn {
		if payload.Grant == nil || payload.Grant.DeniedAt.IsZero() ||
			payload.Grant.DeniedBy == "" || payload.Grant.DeniedBy != payload.Grant.OperatorID ||
			payload.Audit.Subject != payload.Grant.OperatorID {
			return errors.New("provider: withdrawal requires the exact requester and closed grant state")
		}
	}
	if event.Type == AuditTenantErasureRequested || event.Type == AuditUnregisteredTenantOffboarded || event.Type == AuditTenantErasureFailed || event.Type == AuditTenantErasureCompleted {
		status := TenantOffboarding
		switch event.Type {
		case AuditUnregisteredTenantOffboarded, AuditTenantErasureCompleted:
			status = TenantOffboarded
		case AuditTenantErasureFailed:
			status = TenantOffboardFailed
		}
		if payload.Tenant == nil || payload.Tenant.Status != status || payload.Erasure == nil ||
			payload.Erasure.Actor.Subject == "" || payload.Erasure.Actor.Subject != payload.Audit.OperatorID || payload.RequestBinding == "" {
			return errors.New("provider: tenant erasure requires bound registration and actor evidence")
		}
		if payload.Erasure.RegistrationAbsent {
			if payload.Erasure.RegistrationIdentity != "" || payload.Erasure.RegistrationSequence != 0 {
				return errors.New("provider: absent registration cannot also name a live registration")
			}
		} else if event.Type == AuditUnregisteredTenantOffboarded || payload.Erasure.RegistrationIdentity == "" || payload.Erasure.RegistrationSequence == 0 {
			return errors.New("provider: registered tenant erasure requires its exact registration")
		}
	}
	if payload.Audit.Type != "" && payload.Audit.Type != event.Type {
		return fmt.Errorf("provider: %s audit type mismatch %q", event.Type, payload.Audit.Type)
	}
	if payload.Audit.TenantID != "" && payload.Audit.TenantID != event.TenantID {
		return fmt.Errorf("provider: %s audit tenant mismatch %q/%q", event.Type, event.TenantID, payload.Audit.TenantID)
	}
	for name, tenantID := range map[string]string{
		"tenant": func() string {
			if payload.Tenant == nil {
				return ""
			}
			return payload.Tenant.ID
		}(),
		"delegation": func() string {
			if payload.Delegation == nil {
				return ""
			}
			return payload.Delegation.CustomerID
		}(),
		"quota": func() string {
			if payload.Quota == nil {
				return ""
			}
			return payload.Quota.TenantID
		}(),
		"brand": func() string {
			if payload.Brand == nil {
				return ""
			}
			return payload.Brand.TenantID
		}(),
		"break-glass grant": func() string {
			if payload.Grant == nil {
				return ""
			}
			return payload.Grant.TenantID
		}(),
		"tenant snapshot": func() string {
			if payload.Snapshot == nil {
				return ""
			}
			return payload.Snapshot.TenantID
		}(),
		"billing company": func() string {
			if payload.BillingCompany == nil {
				return ""
			}
			return payload.BillingCompany.TenantID
		}(),
	} {
		if tenantID != "" && tenantID != event.TenantID {
			return fmt.Errorf("provider: %s %s tenant mismatch %q/%q", event.Type, name, event.TenantID, tenantID)
		}
	}
	for _, delegation := range payload.Delegations {
		if delegation.CustomerID != event.TenantID {
			return fmt.Errorf("provider: %s delegation tenant mismatch %q/%q",
				event.Type, event.TenantID, delegation.CustomerID)
		}
	}
	if payload.Role != nil && event.TenantID != providerAuthorityTenant {
		return fmt.Errorf("provider: %s role authority tenant mismatch %q", event.Type, event.TenantID)
	}
	if payload.Operator != nil && event.TenantID != providerAuthorityTenant {
		return fmt.Errorf("provider: %s operator authority tenant mismatch %q", event.Type, event.TenantID)
	}
	return nil
}

func applyAuthorityEventTx(ctx context.Context, tx pgx.Tx, event eventspec.Event, payload AuthorityEvent) error {
	effectiveAt := authorityEventTime(event, payload)
	switch event.Type {
	case EventSignInSaved, EventSignInTested, EventSignInSwitchedOn, EventSignInSwitchedOff, EventSignInUsed:
		if payload.SignIn == nil {
			return fmt.Errorf("provider: %s carries no sign-in", event.Type)
		}
		return applySignInTx(ctx, tx, event.Type, event.TenantID, *payload.SignIn, effectiveAt)
	case EventDNSNamePermitted, EventDNSNameRequested, EventDNSNameWithdrawn, EventDNSNameProofChecked:
		if payload.DNSName == nil || payload.DNSName.Name == "" {
			return fmt.Errorf("provider: %s names no DNS name", event.Type)
		}
		return applyDNSNameTx(ctx, tx, event.Type, event.TenantID, *payload.DNSName, effectiveAt)
	case AuditTenantErasureCompleted:
		// Completion is evidence about an earlier verified transaction. Never
		// re-delete or restore customer state when this witness is replayed.
		return nil
	case projections.EventTenantOffboarded, AuditUnregisteredTenantOffboarded:
		// This is a projection of an already-retained core deletion, never a
		// new erase command. Only Provider's derived views are folded here;
		// core owns its own deletion preflight, lifecycle fence and tables.
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, event.TenantID); err != nil {
			return err
		}
		for _, statement := range []string{
			`DELETE FROM provider_breakglass_grants WHERE tenant_id = $1`,
			`DELETE FROM provider_tenant_quotas WHERE tenant_id = $1`,
			`DELETE FROM tenant_branding WHERE tenant_id = $1`,
			// C0231: an erased customer's billing/PSA company mapping goes with it, so a
			// customer later provisioned under the same slug (same derived id) does not
			// inherit it and the (target, company) slot is freed.
			`DELETE FROM provider_billing_companies WHERE tenant_id = $1`,
			`DELETE FROM provider_dns_names WHERE tenant_id = $1`,
			`DELETE FROM provider_sign_in WHERE tenant_id = $1`,
			`DELETE FROM provider_tenants WHERE tenant_id = $1`,
		} {
			if _, err := tx.Exec(ctx, statement, event.TenantID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, providerAuthorityTenant); err != nil {
			return err
		}
		//trstctl:system-query — close the exact erased customer's open grant episodes in the fixed Provider partition.
		if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
			SET revoked_at = $3, revoked_by = 'system:customer-offboard'
			WHERE tenant_id = $1 AND customer_tenant_id = $2 AND revoked_at IS NULL`,
			providerAuthorityTenant, event.TenantID, event.Time.UTC()); err != nil {
			return err
		}
		//trstctl:system-query — fixed Provider partition, revoking only the exact erased customer's authority and retaining its history.
		_, err := tx.Exec(ctx, `UPDATE provider_operator_delegations
			SET revoked_at = $3, revoked_by = 'system:customer-offboard'
			WHERE tenant_id = $1 AND customer_tenant_id = $2 AND revoked_at IS NULL`,
			providerAuthorityTenant, event.TenantID, event.Time.UTC())
		return err
	case EventOperatorUpserted, EventOperatorOffboarded, EventOperatorRoleRevoked:
		if payload.Operator == nil {
			return fmt.Errorf("provider: %s needs operator state", event.Type)
		}
		operator := payload.Operator
		// LS-1-L2: a userName another operator holds is refused before its
		// event. An event already in a log that names one failed its
		// projection live; it is applied without taking the name: an operator
		// that exists takes the rest of its state (an offboard always lands)
		// and keeps its own userName, and one that does not is not created.
		var heldBy string
		//trstctl:system-query — exact fixed-tenant Provider operator projection; no customer-selected tenant enters this statement.
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT id FROM provider_operators
			WHERE tenant_id = $1 AND user_name = $2 AND id <> $3 LIMIT 1), '')`,
			providerAuthorityTenant, operator.UserName, operator.ID).Scan(&heldBy); err != nil {
			return err
		}
		if heldBy != "" {
			//trstctl:system-query — exact fixed-tenant Provider operator projection; no customer-selected tenant enters this statement.
			tag, err := tx.Exec(ctx, `UPDATE provider_operators SET external_id = $3, email = $4, display_name = $5,
				role = $6, active = $7, source = $8, updated_at = $9, deprovisioned_at = $10, revision_event_id = $11
				WHERE tenant_id = $1 AND id = $2`, providerAuthorityTenant,
				operator.ID, operator.ExternalID, operator.Email, operator.DisplayName,
				string(operator.Role), operator.Active, operator.Source, operator.UpdatedAt.UTC(),
				nullTime(operator.DeprovisionedAt), event.ID)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return nil
			}
		} else {
			//trstctl:system-query — exact fixed-tenant Provider operator projection; no customer-selected tenant enters this statement.
			if _, err := tx.Exec(ctx, `INSERT INTO provider_operators
			(tenant_id, id, external_id, user_name, email, display_name, role, active, source,
			 created_at, updated_at, deprovisioned_at, revision_event_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (tenant_id, id) DO UPDATE SET external_id = EXCLUDED.external_id,
			user_name = EXCLUDED.user_name, email = EXCLUDED.email, display_name = EXCLUDED.display_name,
			role = EXCLUDED.role, active = EXCLUDED.active, source = EXCLUDED.source,
			created_at = EXCLUDED.created_at, updated_at = EXCLUDED.updated_at,
			deprovisioned_at = EXCLUDED.deprovisioned_at,
			revision_event_id = EXCLUDED.revision_event_id`, providerAuthorityTenant,
				operator.ID, operator.ExternalID, operator.UserName, operator.Email, operator.DisplayName,
				string(operator.Role), operator.Active, operator.Source, operator.CreatedAt.UTC(),
				operator.UpdatedAt.UTC(), nullTime(operator.DeprovisionedAt), event.ID); err != nil {
				return err
			}
		}
		if !operator.Active {
			//trstctl:system-query — offboarding closes every still-live episode without erasing an earlier one.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
				SET revoked_at = $3, revoked_by = $4
				WHERE tenant_id = $1 AND operator_id = $2 AND revoked_at IS NULL`,
				providerAuthorityTenant, operator.ID, effectiveAt, payload.Audit.OperatorID); err != nil {
				return err
			}
			//trstctl:system-query — one provider-global leaver revokes only that operator's still-live customer authority.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_delegations
				SET revoked_at = COALESCE(revoked_at, $3), revoked_by = CASE WHEN revoked_at IS NULL THEN $4 ELSE revoked_by END
				WHERE tenant_id = $1 AND operator_id = $2 AND revoked_at IS NULL`,
				providerAuthorityTenant, operator.ID, effectiveAt, payload.Audit.OperatorID); err != nil {
				return err
			}
		}
	case AuditTenantProvisioned, AuditTenantSuspended, AuditTenantResumed, AuditTenantOffboarded, AuditTenantErasureRequested, AuditTenantErasureFailed:
		if payload.Tenant == nil {
			return fmt.Errorf("provider: %s needs tenant state", event.Type)
		}
		tenant := payload.Tenant
		// C0222: a provision event creates the registry row and nothing else. If the
		// row exists (a replayed or racing provision), it must never overwrite the
		// customer's current status, name or created_at.
		onConflict := `ON CONFLICT (tenant_id) DO UPDATE SET slug = EXCLUDED.slug, name = EXCLUDED.name,
			status = EXCLUDED.status, created_at = EXCLUDED.created_at, updated_at = EXCLUDED.updated_at`
		if event.Type == AuditTenantProvisioned {
			onConflict = `ON CONFLICT (tenant_id) DO NOTHING`
		}
		//trstctl:system-query — provider-global registry projection, explicitly keyed by the event tenant.
		if _, err := tx.Exec(ctx, `INSERT INTO provider_tenants
			(tenant_id, slug, name, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6) `+onConflict,
			tenant.ID, tenant.Slug, tenant.Name, string(tenant.Status), tenant.CreatedAt.UTC(), tenant.UpdatedAt.UTC()); err != nil {
			return err
		}
		if event.Type == AuditTenantOffboarded {
			//trstctl:system-query — customer offboarding closes its historical grant episodes in the Provider partition.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
				SET revoked_at = $3, revoked_by = 'system:customer-offboard'
				WHERE tenant_id = $1 AND customer_tenant_id = $2 AND revoked_at IS NULL`,
				providerAuthorityTenant, event.TenantID, effectiveAt); err != nil {
				return err
			}
			//trstctl:system-query — offboarding retires authority over this exact customer but keeps the historical row.
			_, err := tx.Exec(ctx, `UPDATE provider_operator_delegations
				SET revoked_at = COALESCE(revoked_at, $3), revoked_by = CASE WHEN revoked_at IS NULL THEN 'system:customer-offboard' ELSE revoked_by END
				WHERE tenant_id = $1 AND customer_tenant_id = $2 AND revoked_at IS NULL`,
				providerAuthorityTenant, event.TenantID, effectiveAt)
			return err
		}
	case EventDelegationGranted:
		delegations := authorityDelegations(payload)
		if len(delegations) == 0 {
			return errors.New("provider: delegation grant event needs delegation state")
		}
		for _, d := range delegations {
			//trstctl:system-query — a new grant supersedes an open episode but cannot erase that episode's prior grant time.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
				SET revoked_at = $5, revoked_by = 'system:grant-superseded'
				WHERE tenant_id = $1 AND operator_id = $2 AND customer_tenant_id = $3 AND operation = $4
				  AND revoked_at IS NULL`,
				providerAuthorityTenant, d.OperatorID, d.CustomerID, string(d.Operation), effectiveAt); err != nil {
				return err
			}
			//trstctl:system-query — each immutable grant event adds one operator-visible episode, even for a previously revoked tuple.
			if _, err := tx.Exec(ctx, `INSERT INTO provider_operator_grant_episodes
				(tenant_id, grant_event_id, operator_id, customer_tenant_id, operation, source, granted_by, granted_at, expires_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
				providerAuthorityTenant, event.ID, d.OperatorID, d.CustomerID, string(d.Operation),
				normalizeDelegationSource(d.Source), d.GrantedBy, effectiveAt, nullTime(d.ExpiresAt)); err != nil {
				return err
			}
			//trstctl:system-query — provider authority projection, keyed by exact operator/customer/operation.
			if _, err := tx.Exec(ctx, `INSERT INTO provider_operator_delegations
				(tenant_id, operator_id, customer_tenant_id, operation, granted_by, granted_at, source, expires_at,
				 revoked_at, revoked_by)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULL, '')
				ON CONFLICT (tenant_id, operator_id, customer_tenant_id, operation) DO UPDATE SET
				granted_by = EXCLUDED.granted_by, granted_at = EXCLUDED.granted_at,
				source = EXCLUDED.source, expires_at = EXCLUDED.expires_at,
				revoked_at = NULL, revoked_by = ''`,
				providerAuthorityTenant, d.OperatorID, d.CustomerID, string(d.Operation), d.GrantedBy, effectiveAt,
				normalizeDelegationSource(d.Source), nullTime(d.ExpiresAt)); err != nil {
				return err
			}
		}
	case EventDelegationRevoked:
		delegations := authorityDelegations(payload)
		if len(delegations) == 0 {
			return errors.New("provider: delegation revoke event needs delegation state")
		}
		for _, d := range delegations {
			//trstctl:system-query — retire only the open episode; retained earlier episodes remain immutable evidence.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
				SET revoked_at = $5, revoked_by = $6
				WHERE tenant_id = $1 AND operator_id = $2 AND customer_tenant_id = $3 AND operation = $4
				  AND revoked_at IS NULL`,
				providerAuthorityTenant, d.OperatorID, d.CustomerID, string(d.Operation), effectiveAt, payload.Audit.OperatorID); err != nil {
				return err
			}
			//trstctl:system-query — provider authority projection, retiring the exact event-named grant while retaining evidence.
			if _, err := tx.Exec(ctx, `UPDATE provider_operator_delegations
				SET revoked_at = COALESCE(revoked_at, $5), revoked_by = CASE WHEN revoked_at IS NULL THEN $6 ELSE revoked_by END
				WHERE tenant_id = $1 AND operator_id = $2 AND customer_tenant_id = $3 AND operation = $4`,
				providerAuthorityTenant, d.OperatorID, d.CustomerID, string(d.Operation), effectiveAt, payload.Audit.OperatorID); err != nil {
				return err
			}
		}
	case EventRoleUpserted, EventRoleDeleted:
		if payload.Role == nil || payload.Role.Name == "" {
			return fmt.Errorf("provider: %s needs role state", event.Type)
		}
		if event.Type == EventRoleDeleted {
			//trstctl:system-query — fixed-tenant Provider role projection; no customer-selected tenant enters this statement.
			_, err := tx.Exec(ctx, `DELETE FROM provider_roles WHERE tenant_id = $1 AND name = $2`, providerAuthorityTenant, payload.Role.Name)
			return err
		}
		//trstctl:system-query — fixed-tenant Provider role projection; no customer-selected tenant enters this statement.
		_, err := tx.Exec(ctx, `INSERT INTO provider_roles (tenant_id, name, description, permissions, created_by, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, name) DO UPDATE SET description = EXCLUDED.description, permissions = EXCLUDED.permissions,
			created_by = EXCLUDED.created_by, created_at = EXCLUDED.created_at, updated_at = EXCLUDED.updated_at`,
			providerAuthorityTenant, payload.Role.Name, payload.Role.Description, permissionStrings(payload.Role.Permissions),
			payload.Role.CreatedBy, payload.Role.CreatedAt.UTC(), effectiveAt)
		return err
	case EventTenantQuotaSet:
		if payload.Quota == nil {
			return errors.New("provider: quota event needs quota state")
		}
		q := payload.Quota
		_, err := tx.Exec(ctx, `INSERT INTO provider_tenant_quotas
			(tenant_id, max_agents, max_tenants, max_certificates_stored, max_secrets_stored, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, nullif($6, ''), $7)
			ON CONFLICT (tenant_id) DO UPDATE SET max_agents = EXCLUDED.max_agents,
			max_tenants = EXCLUDED.max_tenants, max_certificates_stored = EXCLUDED.max_certificates_stored,
			max_secrets_stored = EXCLUDED.max_secrets_stored, updated_by = EXCLUDED.updated_by,
			updated_at = EXCLUDED.updated_at`, q.TenantID, q.MaxAgents, q.MaxTenants,
			q.MaxCertificatesStored, q.MaxSecretsStored, q.UpdatedBy, effectiveAt)
		return err
	case EventTenantBillingCompanySet, EventTenantBillingCompanyCleared:
		return applyBillingCompany(ctx, tx, event.Type, event.TenantID, payload, effectiveAt)
	case EventTemplateRecorded:
		t := payload.Template
		if t == nil || t.ID == "" || t.Version < 1 || event.TenantID != providerAuthorityTenant {
			return errors.New("provider: template event needs template state under the Provider authority tenant")
		}
		baseline, err := json.Marshal(t.Baseline)
		if err != nil {
			return err
		}
		//trstctl:system-query — fixed-tenant Provider template projection; versions are immutable, so a replay rewrites identical values.
		_, err = tx.Exec(ctx, `INSERT INTO provider_tenant_templates
			(tenant_id, template_id, version, name, baseline, digest, recorded_by, recorded_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (tenant_id, template_id, version) DO UPDATE SET name = EXCLUDED.name, baseline = EXCLUDED.baseline,
			digest = EXCLUDED.digest, recorded_by = EXCLUDED.recorded_by, recorded_at = EXCLUDED.recorded_at`,
			providerAuthorityTenant, t.ID, t.Version, t.Name, baseline, t.Digest, t.RecordedBy, effectiveAt)
		return err
	case EventTenantTemplateApplied:
		a := payload.TemplateApplication
		if a == nil || a.TemplateID == "" || a.TenantID != event.TenantID {
			return errors.New("provider: template application event needs the application of its own customer")
		}
		results, err := json.Marshal(a.Results)
		if err != nil {
			return err
		}
		//trstctl:system-query — customer-keyed binding written by the trusted Provider projection; the event's tenant names the row.
		_, err = tx.Exec(ctx, `INSERT INTO provider_tenant_template_bindings
			(tenant_id, template_id, version, digest, complete, results, applied_by, applied_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			ON CONFLICT (tenant_id) DO UPDATE SET template_id = EXCLUDED.template_id, version = EXCLUDED.version,
			digest = EXCLUDED.digest, complete = EXCLUDED.complete, results = EXCLUDED.results,
			applied_by = EXCLUDED.applied_by, applied_at = EXCLUDED.applied_at`,
			a.TenantID, a.TemplateID, a.Version, a.Digest, a.Complete, results, a.AppliedBy, effectiveAt)
		return err
	case EventTenantBrandSet:
		if payload.Brand == nil {
			return errors.New("provider: brand event needs brand state")
		}
		b := payload.Brand
		tokens, err := json.Marshal(payload.BrandTokenOverrides)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tenant_branding
			(tenant_id, product_name, logo_data_uri, login_message, token_overrides,
			 email_from_name, email_footer, custom_domain, updated_at, revision)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id) DO UPDATE SET product_name = EXCLUDED.product_name,
			logo_data_uri = EXCLUDED.logo_data_uri, login_message = EXCLUDED.login_message,
			token_overrides = EXCLUDED.token_overrides, email_from_name = EXCLUDED.email_from_name,
			email_footer = EXCLUDED.email_footer, custom_domain = EXCLUDED.custom_domain,
			updated_at = EXCLUDED.updated_at, revision = EXCLUDED.revision`, b.TenantID, b.ProductName, b.LogoDataURI,
			b.LoginMessage, tokens, b.EmailFromName, b.EmailFooter, b.CustomDomain, effectiveAt, event.ID)
		return err
	case AuditBreakGlassRequested, AuditBreakGlassConsented, AuditBreakGlassDenied, AuditBreakGlassWithdrawn, AuditBreakGlassAccessed:
		if payload.Grant == nil {
			return fmt.Errorf("provider: %s needs break-glass state", event.Type)
		}
		g := payload.Grant
		if event.Type == AuditBreakGlassRequested {
			// A95: the customer sees the Provider's request under its own
			// tenant, so its people can approve or deny it by grant id.
			if err := corestore.ProjectProviderAccessRequestTx(ctx, tx, corestore.ProviderAccessRequest{
				TenantID: g.TenantID, GrantID: g.ID, OperatorEmail: g.OperatorEmail, Reason: g.Reason,
				RequestedAt: g.RequestedAt, ExpiresAt: g.ExpiresAt,
			}); err != nil {
				return err
			}
		}
		//trstctl:system-query — provider break-glass projection, keyed by the exact grant and event tenant.
		_, err := tx.Exec(ctx, `INSERT INTO provider_breakglass_grants
			(id, tenant_id, operator_id, operator_email, reason, requested_at, expires_at,
			 consented_at, consented_by, denied_at, denied_by, revoked_at, use_count,
			 consented_at_2, consented_by_2, consented_by_email, consented_by_2_email,
			 tenant_consent_required, tenant_consent_approvals)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, nullif($15, ''), $16, $17, $18, $19)
			ON CONFLICT (id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id,
			operator_id = EXCLUDED.operator_id, operator_email = EXCLUDED.operator_email,
			reason = EXCLUDED.reason, requested_at = EXCLUDED.requested_at, expires_at = EXCLUDED.expires_at,
			consented_at = EXCLUDED.consented_at, consented_by = EXCLUDED.consented_by,
			denied_at = EXCLUDED.denied_at, denied_by = EXCLUDED.denied_by,
			revoked_at = EXCLUDED.revoked_at, use_count = EXCLUDED.use_count,
			consented_at_2 = EXCLUDED.consented_at_2, consented_by_2 = EXCLUDED.consented_by_2,
			consented_by_email = EXCLUDED.consented_by_email, consented_by_2_email = EXCLUDED.consented_by_2_email,
			tenant_consent_required = EXCLUDED.tenant_consent_required,
			tenant_consent_approvals = EXCLUDED.tenant_consent_approvals`,
			g.ID, g.TenantID, g.OperatorID, g.OperatorEmail, g.Reason, g.RequestedAt.UTC(), g.ExpiresAt.UTC(),
			nullTime(g.ConsentedAt), g.ConsentedBy, nullTime(g.DeniedAt), g.DeniedBy,
			nullTime(g.RevokedAt), g.UseCount, nullTime(g.SecondConsentedAt), g.SecondConsentedBy,
			g.ConsentedByEmail, g.SecondConsentedByEmail,
			g.PolicyConsentRequired, g.PolicyConsentApprovals)
		return err
	}
	if operation, ok := delegationOperationForEvent(event.Type); ok && payload.Audit.OperatorID != "" && event.TenantID != providerAuthorityTenant {
		//trstctl:system-query — last use belongs to the open episode that actually authorized this customer action.
		if _, err := tx.Exec(ctx, `UPDATE provider_operator_grant_episodes
			SET last_used_at = $5
			WHERE tenant_id = $1 AND operator_id = $2 AND customer_tenant_id = $3 AND operation = $4
			  AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $5)`,
			providerAuthorityTenant, payload.Audit.OperatorID, event.TenantID, string(operation), effectiveAt); err != nil {
			return err
		}
		//trstctl:system-query — last use is derived from the exact successful immutable customer action and updates only its exact active authority row.
		if _, err := tx.Exec(ctx, `UPDATE provider_operator_delegations
			SET last_used_at = $5
			WHERE tenant_id = $1 AND operator_id = $2 AND customer_tenant_id = $3 AND operation = $4
			  AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > $5)`,
			providerAuthorityTenant, payload.Audit.OperatorID, event.TenantID, string(operation), effectiveAt); err != nil {
			return err
		}
	}
	return nil
}

func normalizeDelegationSource(source string) string {
	if source = strings.TrimSpace(source); source != "" {
		return source
	}
	return "legacy_local_command"
}

func delegationOperationForEvent(eventType string) (Operation, bool) {
	switch eventType {
	case AuditTenantProvisioned, EventTenantQuotaSet, EventTenantBrandSet,
		EventTenantBillingCompanySet, EventTenantBillingCompanyCleared:
		return OpProvision, true
	case AuditTenantSuspended:
		return OpSuspend, true
	case AuditTenantResumed:
		return OpResume, true
	case AuditTenantOffboarded, AuditTenantErasureRequested:
		return OpOffboard, true
	case AuditBreakGlassRequested, AuditBreakGlassAccessed:
		return OpBreakGlass, true
	default:
		return "", false
	}
}

func authorityDelegations(payload AuthorityEvent) []DelegationMutation {
	if len(payload.Delegations) > 0 {
		return payload.Delegations
	}
	if payload.Delegation != nil {
		return []DelegationMutation{*payload.Delegation}
	}
	return nil
}

// namesProviderActor says which events carry the operator as their actor. The lifecycle
// commands are left out: a recovery rebuilds them without one and compares the two.
func namesProviderActor(typ string) bool {
	switch typ {
	case AuditProviderTenantRead, AuditProviderActionRefused, AuditProviderWorkOpened,
		EventDNSNamePermitted, EventDNSNameRequested, EventDNSNameWithdrawn, EventDNSNameProofChecked,
		EventSignInSaved, EventSignInSwitchedOn, EventSignInSwitchedOff,
		EventDelegationGranted, EventDelegationRevoked,
		AuditBreakGlassRequested, AuditBreakGlassConsented, AuditBreakGlassAccessed, AuditBreakGlassEnded:
		return true
	}
	return false
}
