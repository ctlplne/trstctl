// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/credref"
	"trstctl.com/trstctl/internal/license"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantsignin"
)

// The events of a customer's sign-in. Each is one event in the customer's history.
const (
	EventSignInSaved       = "provider.sign_in_saved"
	EventSignInTested      = "provider.sign_in_tested"
	EventSignInSwitchedOn  = "provider.sign_in_switched_on"
	EventSignInSwitchedOff = "provider.sign_in_switched_off"
	EventSignInUsed        = "provider.sign_in_used"
)

// SignInChange is what one of these events records: the settings, without any secret, and
// the number of the draft that they are.
type SignInChange struct {
	Version  int                    `json:"version,omitempty"`
	Settings *tenantsignin.Settings `json:"settings,omitempty"`
}

const (
	maxSignInGroups    = 50
	maxSignInText      = 512
	signInSecretPrefix = "sign-in/"
)

// SignIns are the sign-ins recorded for customers while the product runs. Core reads them at
// each sign-in (tenantsignin.Source); the Provider routes and the customer's own change them.
type SignIns struct {
	store     *corestore.Store
	mutations MutationSink
	license   *license.Manager
	// File is the deployment's own OpenID Connect sign-in from the settings file, and
	// ProviderIssuer the one that the provider's staff use.
	File           config.OIDC
	ProviderIssuer string
}

var _ tenantsignin.Source = (*SignIns)(nil)

// NewSignIns reads and records customers' sign-ins. Reading goes on whatever the license
// says, so that a lapsed license never locks a customer out; only changes are refused.
func NewSignIns(st *corestore.Store, mutations MutationSink, lic *license.Manager, file config.OIDC, providerIssuer string) *SignIns {
	return &SignIns{store: st, mutations: mutations, license: lic, File: file, ProviderIssuer: providerIssuer}
}

// Organization implements tenantsignin.Source: the customer's ID or its short name.
func (s *SignIns) Organization(ctx context.Context, ref string) (string, bool, error) {
	id := strings.TrimSpace(ref)
	if _, err := uuid.Parse(id); err != nil {
		id = CustomerID(strings.ToLower(id))
	}
	kept, err := s.store.ProviderCustomer(ctx, id)
	return id, kept && err == nil, err
}

type signInRow struct {
	tenantsignin.State
	testedVersion int
}

// State implements tenantsignin.Source.
func (s *SignIns) State(ctx context.Context, tenantID string) (tenantsignin.State, error) {
	var out signInRow
	err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		var draft, live []byte
		err := tx.QueryRow(ctx, `SELECT draft, draft_version, tested_version, live, used FROM provider_sign_in WHERE tenant_id = $1`,
			tenantID).Scan(&draft, &out.DraftVersion, &out.testedVersion, &live, &out.Used)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if out.Draft, err = decodeSignIn(draft); err != nil {
			return err
		}
		out.Live, err = decodeSignIn(live)
		return err
	})
	out.Tested = out.Draft != nil && out.testedVersion == out.DraftVersion
	return out.State, err
}

func decodeSignIn(raw []byte) (*tenantsignin.Settings, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out tenantsignin.Settings
	return &out, json.Unmarshal(raw, &out)
}

// GroupTenants implements tenantsignin.Source.
func (s *SignIns) GroupTenants(ctx context.Context, groups []string) (map[string][]tenantsignin.Mapping, error) {
	all, err := s.all(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]tenantsignin.Mapping{}
	for _, row := range all {
		if row.live == nil || row.live.Kind != tenantsignin.KindGroup {
			continue
		}
		for _, m := range row.live.Groups {
			if slices.Contains(groups, m.Group) {
				out[row.tenantID] = append(out[row.tenantID], m)
			}
		}
	}
	return out, nil
}

type recordedSignIn struct {
	tenantID    string
	draft, live *tenantsignin.Settings
}

// all reads every customer's recorded sign-in, to keep identity providers and groups apart
// and to place a person who did not name their organization.
func (s *SignIns) all(ctx context.Context) ([]recordedSignIn, error) {
	//trstctl:system-query — cross-tenant by design: no two customers may share an identity provider or a group; only the matching tenant ID leaves this package.
	rows, err := s.store.SystemPool().Query(ctx, `SELECT tenant_id::text, draft, live FROM provider_sign_in`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []recordedSignIn
	for rows.Next() {
		var row recordedSignIn
		var draft, live []byte
		if err := rows.Scan(&row.tenantID, &draft, &live); err != nil {
			return nil, err
		}
		if row.draft, err = decodeSignIn(draft); err != nil {
			return nil, err
		}
		if row.live, err = decodeSignIn(live); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// writable refuses a change where the license or the deployment does not allow one.
func (s *SignIns) writable(ctx context.Context, tenantID string) error {
	if s.mutations == nil || s.license == nil || s.license.Mode(license.FeatureProviderPlane) != license.ModeEnabled {
		return ErrSignInNeedsLicense
	}
	kept, err := s.store.ProviderCustomer(ctx, tenantID)
	if err != nil {
		return err
	}
	if !kept {
		return tenantsignin.ErrNotKept
	}
	return nil
}

// ErrSignInNeedsLicense refuses a change without a current Provider license.
var ErrSignInNeedsLicense = fmt.Errorf("%w: changing a customer's sign-in needs a current Provider license", tenantsignin.ErrNotKept)

func invalidSignIn(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{tenantsignin.ErrInvalid}, args...)...)
}

// normalize checks what can be checked without another customer's records.
func (s *SignIns) normalize(ctx context.Context, tenantID string, in tenantsignin.Settings) (tenantsignin.Settings, error) {
	out := tenantsignin.Settings{Kind: in.Kind, Groups: []tenantsignin.Mapping{}}
	if len(in.Groups) == 0 || len(in.Groups) > maxSignInGroups {
		return out, invalidSignIn("name from 1 to %d groups and the roles that each gets", maxSignInGroups)
	}
	builtin := authz.BuiltinRoles()
	seen := map[string]bool{}
	for _, m := range in.Groups {
		group := strings.TrimSpace(m.Group)
		if group == "" || len(group) > maxSignInText || seen[group] || len(m.Roles) == 0 {
			return out, invalidSignIn("each group needs a name, once, and at least one role")
		}
		for _, role := range m.Roles {
			if _, ok := builtin[role]; !ok {
				return out, invalidSignIn("%q is not a built-in role", role)
			}
		}
		seen[group] = true
		out.Groups = append(out.Groups, tenantsignin.Mapping{Group: group, Roles: slices.Clone(m.Roles)})
	}
	switch in.Kind {
	case tenantsignin.KindGroup:
		if !s.File.Enabled || s.File.GroupsClaim == "" {
			return out, invalidSignIn("this installation's shared identity provider does not send groups; the deployment operator sets auth.oidc.groups_claim")
		}
		return out, nil
	case tenantsignin.KindOwn:
		return s.normalizeOwn(ctx, tenantID, in, out)
	}
	return out, invalidSignIn("kind is own or group")
}

func (s *SignIns) normalizeOwn(ctx context.Context, tenantID string, in, out tenantsignin.Settings) (tenantsignin.Settings, error) {
	out.Issuer, out.ClientID = strings.TrimSpace(in.Issuer), strings.TrimSpace(in.ClientID)
	out.GroupsClaim, out.Scopes = strings.TrimSpace(in.GroupsClaim), slices.Clone(in.Scopes)
	out.ClientSecretRef = strings.TrimSpace(in.ClientSecretRef)
	issuer, err := url.Parse(out.Issuer)
	// Always https: a customer names this address, so it must never lead into the server itself.
	if err != nil || !strings.EqualFold(issuer.Scheme, "https") || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return out, invalidSignIn("the issuer is the identity provider's https address")
	}
	if out.ClientID == "" || len(out.ClientID) > maxSignInText || len(out.Issuer) > maxSignInText || len(out.GroupsClaim) > 100 || len(out.Scopes) > 10 {
		return out, invalidSignIn("give the client ID that the identity provider issued")
	}
	if sameIssuer(out.Issuer, s.File.Issuer) || sameIssuer(out.Issuer, s.ProviderIssuer) {
		return out, fmt.Errorf("%w: this is the identity provider of the installation or of your provider; map a group of it instead", tenantsignin.ErrTaken)
	}
	if out.ClientSecretRef == "" {
		return out, nil
	}
	// The secret is sent to the identity provider. Its name carries the host it may go to, so
	// that no other secret, and no secret of another identity provider, is ever sent there.
	want := signInSecretPrefix + strings.ToLower(issuer.Host)
	ref, err := credref.Parse(out.ClientSecretRef)
	if err != nil || ref.Name != want {
		return out, invalidSignIn("keep the client secret in the organization's secrets as %s and give secret://%s", want, want)
	}
	if _, err := s.store.GetSecret(ctx, tenantID, ref.Name); err != nil {
		if errors.Is(err, corestore.ErrSecretNotFound) {
			return out, invalidSignIn("there is no secret %s in this organization yet", ref.Name)
		}
		return out, err
	}
	return out, nil
}

func sameIssuer(a, b string) bool {
	return b != "" && strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

// apart keeps two customers from ever sharing a way in: an identity provider belongs to one
// customer, and so does a group of the shared one, also as a draft.
func (s *SignIns) apart(ctx context.Context, tenantID string, in tenantsignin.Settings) error {
	if in.Kind == tenantsignin.KindGroup {
		for _, m := range s.File.TenantMappings {
			if m.TenantID != tenantID && slices.ContainsFunc(in.Groups, func(g tenantsignin.Mapping) bool { return g.Group == m.Group }) {
				return fmt.Errorf("%w: the settings file gives group %q to another organization", tenantsignin.ErrTaken, m.Group)
			}
		}
	}
	all, err := s.all(ctx)
	if err != nil {
		return err
	}
	for _, row := range all {
		if row.tenantID == tenantID {
			continue
		}
		for _, other := range []*tenantsignin.Settings{row.draft, row.live} {
			if other != nil && overlapping(in, *other) {
				return tenantsignin.ErrTaken
			}
		}
	}
	return nil
}

func overlapping(a, b tenantsignin.Settings) bool {
	if a.Kind != b.Kind {
		return false
	}
	if a.Kind == tenantsignin.KindOwn {
		return sameIssuer(a.Issuer, b.Issuer)
	}
	return slices.ContainsFunc(a.Groups, func(g tenantsignin.Mapping) bool {
		return slices.ContainsFunc(b.Groups, func(o tenantsignin.Mapping) bool { return o.Group == g.Group })
	})
}

// ordered runs fn while no other Provider change is made on any replica, so that two
// customers cannot take the same identity provider or group at the same moment.
func (s *SignIns) ordered(ctx context.Context, fn func(context.Context) error) error {
	if fenced, ok := s.mutations.(interface {
		withMutationFence(context.Context, func(context.Context) error) error
	}); ok {
		return fenced.withMutationFence(ctx, fn)
	}
	return fn(ctx)
}

func (s *SignIns) append(ctx context.Context, typ, tenantID, key string, change SignInChange, audit AuditEvent) error {
	now := time.Now().UTC()
	audit.Type, audit.TenantID, audit.At = typ, tenantID, now
	_, err := s.mutations.Append(ctx, typ+"\x00"+tenantID+"\x00"+key, typ, tenantID,
		AuthorityEvent{SignIn: &change, Audit: audit, EffectiveAt: now})
	return err
}

func (s *SignIns) save(ctx context.Context, tenantID string, in tenantsignin.Settings, key string, audit AuditEvent) error {
	if err := s.writable(ctx, tenantID); err != nil {
		return err
	}
	settings, err := s.normalize(ctx, tenantID, in)
	if err != nil {
		return err
	}
	return s.ordered(ctx, func(ctx context.Context) error {
		if err := s.apart(ctx, tenantID, settings); err != nil {
			return err
		}
		state, err := s.State(ctx, tenantID)
		if err != nil {
			return err
		}
		return s.append(ctx, EventSignInSaved, tenantID, key, SignInChange{Version: state.DraftVersion + 1, Settings: &settings}, audit)
	})
}

// switchOn makes the tested draft live. own limits the caller to the customer's own identity
// provider, which is all that the customer itself may change.
func (s *SignIns) switchOn(ctx context.Context, tenantID string, version int, key string, own bool, audit AuditEvent) error {
	if err := s.writable(ctx, tenantID); err != nil {
		return err
	}
	return s.ordered(ctx, func(ctx context.Context) error {
		state, err := s.State(ctx, tenantID)
		if err != nil {
			return err
		}
		if state.Draft == nil {
			return tenantsignin.ErrNothingRecorded
		}
		if own && (state.Draft.Kind != tenantsignin.KindOwn || state.Live != nil && state.Live.Kind != tenantsignin.KindOwn) {
			return errProvidersGroup
		}
		// The draft that was saved after the decision was not the one decided.
		if !state.Tested || state.DraftVersion != version {
			return tenantsignin.ErrNotTested
		}
		if err := s.apart(ctx, tenantID, *state.Draft); err != nil {
			return err
		}
		return s.append(ctx, EventSignInSwitchedOn, tenantID, key, SignInChange{Version: state.DraftVersion, Settings: state.Draft}, audit)
	})
}

var errProvidersGroup = fmt.Errorf("%w: your provider's group sign-in applies; only your provider changes it", tenantsignin.ErrNotKept)

func (s *SignIns) switchOff(ctx context.Context, tenantID, key string, own bool, audit AuditEvent) error {
	if err := s.writable(ctx, tenantID); err != nil {
		return err
	}
	return s.ordered(ctx, func(ctx context.Context) error {
		state, err := s.State(ctx, tenantID)
		if err != nil {
			return err
		}
		if state.Live == nil {
			return tenantsignin.ErrNothingRecorded
		}
		if own && state.Live.Kind != tenantsignin.KindOwn {
			return errProvidersGroup
		}
		return s.append(ctx, EventSignInSwitchedOff, tenantID, key, SignInChange{}, audit)
	})
}

// Save implements tenantsignin.Source for the customer's own administrator.
func (s *SignIns) Save(ctx context.Context, tenantID string, in tenantsignin.Settings, by, key string) error {
	if in.Kind != tenantsignin.KindOwn {
		return errProvidersGroup
	}
	return s.save(ctx, tenantID, in, key, AuditEvent{Subject: by})
}

// SwitchOn implements tenantsignin.Source.
func (s *SignIns) SwitchOn(ctx context.Context, tenantID string, version int, by, key string) error {
	return s.switchOn(ctx, tenantID, version, key, true, AuditEvent{Subject: by})
}

// SwitchOff implements tenantsignin.Source.
func (s *SignIns) SwitchOff(ctx context.Context, tenantID, by, key string) error {
	return s.switchOff(ctx, tenantID, key, true, AuditEvent{Subject: by})
}

// Tested implements tenantsignin.Source. It records nothing for a draft that was replaced
// while the test ran.
func (s *SignIns) Tested(ctx context.Context, tenantID string, version int) error {
	state, err := s.State(ctx, tenantID)
	if err != nil || state.DraftVersion != version || state.Tested || s.mutations == nil {
		return err
	}
	return s.append(ctx, EventSignInTested, tenantID, strconv.Itoa(version), SignInChange{Version: version}, AuditEvent{Subject: "test-sign-in"})
}

// Used implements tenantsignin.Source.
func (s *SignIns) Used(ctx context.Context, tenantID string) error {
	state, err := s.State(ctx, tenantID)
	if err != nil || state.Live == nil || state.Used || s.mutations == nil {
		return err
	}
	return s.append(ctx, EventSignInUsed, tenantID, strconv.Itoa(state.DraftVersion), SignInChange{}, AuditEvent{Subject: "sign-in"})
}

// applySignInTx projects the sign-in events.
func applySignInTx(ctx context.Context, tx pgx.Tx, typ, tenantID string, change SignInChange, at time.Time) error {
	if _, err := tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, tenantID); err != nil {
		return err
	}
	var settings []byte
	if change.Settings != nil {
		var err error
		if settings, err = json.Marshal(change.Settings); err != nil {
			return err
		}
	}
	var err error
	switch typ {
	case EventSignInSaved:
		_, err = tx.Exec(ctx, `INSERT INTO provider_sign_in (tenant_id, draft, draft_version, set_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (tenant_id) DO UPDATE SET draft = EXCLUDED.draft, draft_version = EXCLUDED.draft_version, set_at = EXCLUDED.set_at`,
			tenantID, settings, change.Version, at)
	case EventSignInTested:
		_, err = tx.Exec(ctx, `UPDATE provider_sign_in SET tested_version = $2 WHERE tenant_id = $1 AND draft_version = $2`, tenantID, change.Version)
	case EventSignInSwitchedOn:
		_, err = tx.Exec(ctx, `UPDATE provider_sign_in SET live = $2, draft = NULL, used = false, set_at = $3 WHERE tenant_id = $1`,
			tenantID, settings, at)
	case EventSignInSwitchedOff:
		_, err = tx.Exec(ctx, `UPDATE provider_sign_in SET live = NULL, used = false, set_at = $2 WHERE tenant_id = $1`, tenantID, at)
	case EventSignInUsed:
		_, err = tx.Exec(ctx, `UPDATE provider_sign_in SET used = true WHERE tenant_id = $1`, tenantID)
	}
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('trstctl.tenant_id', $1, true)`, providerAuthorityTenant)
	return err
}
