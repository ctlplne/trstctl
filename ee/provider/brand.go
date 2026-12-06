// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Per-customer white-label brand administration on the provider plane (epic L3).
//
// Brand WRITES live here for the same reason quota writes do: the brand — and
// especially the custom domain — is a claim about a customer that the customer
// must not make about themselves. A tenant-reachable brand route would let one
// customer set a product name or seize a custom domain, and the whole point of
// white-label is that the PROVIDER decides how their customer's screen looks.
//
// BrandStore is the durable half the plane writes through; ee/whitelabel's
// PGStore satisfies it. The plane holds only this narrow interface so it does
// not depend on the whitelabel package's record shape.

// TenantBrand is the operator-supplied brand for one customer.
type TenantBrand struct {
	TenantID       string
	ProductName    string
	LogoDataURI    string
	LoginMessage   string
	EmailFromName  string
	EmailFooter    string
	CustomDomain   string
	TokenOverrides map[string]string `json:"-"`
	Revision       string            `json:"-"`
}

// BrandStore is the read-view cache seam. The PostgreSQL brand store exposes
// no writer; after the event projection commits, the resolver cache is cleared
// so the new projected row is served immediately.
type BrandStore interface {
	Invalidate()
	TenantBrand(context.Context, string) (*TenantBrand, error)
}

type legacyBrandStore interface {
	BrandStore
	SetTenantBrand(context.Context, TenantBrand) error
}

// SetTenantBrand persists a customer's white-label brand.
//
// Provision-class authority, like quota: how a customer's product appears is a
// provisioning decision, and the operator trusted to create a tenancy is the
// one trusted to brand it. The tenant id comes from the PATH the operator was
// authorized against, never the body — a body naming a different customer would
// turn an authorization on one tenancy into a write on another, and with a
// custom domain that would be one customer seizing another's host.
func (s *Service) SetTenantBrand(ctx context.Context, actor Operator, customerID string, brand TenantBrand, expectedRevision string) error {
	if err := s.requirePermission(ctx, actor, PermBrandWrite); err != nil {
		return err
	}
	if err := s.authorize(ctx, actor, customerID, OpProvision, ClassBrand); err != nil {
		return err
	}
	if s.brands == nil {
		// Fail closed and name the missing piece: a provider who wired
		// authentication and delegation and still cannot set a brand needs to
		// know the brand store is not attached, not to re-check their grants.
		return fmt.Errorf("%w: no durable white-label store is attached on this deployment, so a "+
			"brand could not survive a restart; refusing to accept one that would silently evaporate",
			ErrForbidden)
	}
	brand.TenantID = customerID
	brand.Revision = ""
	brand.ProductName = strings.TrimSpace(brand.ProductName)
	brand.CustomDomain = strings.ToLower(strings.TrimSpace(brand.CustomDomain))
	if err := validateBrandDomain(brand.CustomDomain); err != nil {
		return err
	}
	if s.reservedHosts[brand.CustomDomain] {
		return ErrBrandDomainReserved
	}
	// Binding a host name is a claim about who owns it, and nothing here proves
	// ownership. So a new or changed custom domain takes Provider-admin
	// authority; an operator with only brand:write on a delegated customer
	// keeps the bound domain as it is (C0221).
	if brand.CustomDomain != "" {
		current, err := s.brands.TenantBrand(ctx, customerID)
		if err != nil {
			return err
		}
		if current == nil || !strings.EqualFold(strings.TrimSpace(current.CustomDomain), brand.CustomDomain) {
			if err := s.requirePermission(ctx, actor, PermOperatorsAdmin); err != nil {
				if errors.Is(err, ErrForbidden) {
					return ErrBrandDomainAdminOnly
				}
				return err
			}
		}
	}
	now := s.clock()
	if s.mutations != nil {
		if _, err := s.emit(ctx, EventTenantBrandSet, customerID, AuthorityEvent{Brand: &brand, BrandTokenOverrides: brand.TokenOverrides, BrandExpectedRevision: &expectedRevision,
			Audit: AuditEvent{Type: EventTenantBrandSet, TenantID: customerID,
				OperatorID: actor.ID, OperatorEmail: actor.Email, At: now}}); err != nil {
			return err
		}
		s.brands.Invalidate()
		return nil
	}
	legacy, ok := s.brands.(legacyBrandStore)
	if !ok {
		return fmt.Errorf("provider: production brand stores require the event mutation sink")
	}
	current, err := s.brands.TenantBrand(ctx, customerID)
	if err != nil {
		return err
	}
	if brandRevision(current) != expectedRevision {
		return ErrBrandRevisionConflict
	}
	if err := legacy.SetTenantBrand(ctx, brand); err != nil {
		// A custom-domain collision (two tenants claiming one host) surfaces
		// from the store's uniqueness constraint. It is the store's job to
		// refuse it; the plane passes the refusal through rather than guessing.
		return err
	}
	return s.record(ctx, AuditEvent{Type: EventTenantBrandSet, TenantID: customerID,
		OperatorID: actor.ID, OperatorEmail: actor.Email, At: now})
}

func brandRevision(brand *TenantBrand) string {
	if brand == nil || brand.Revision == "" {
		return "0"
	}
	return brand.Revision
}

// GetTenantBrand reads only the exact delegated customer's projected brand.
// A missing record is an explicit default with revision 0, never another
// customer's provider-wide fallback.
func (s *Service) GetTenantBrand(ctx context.Context, actor Operator, customerID string) (TenantBrand, error) {
	if err := s.requireOperator(actor); err != nil {
		return TenantBrand{}, err
	}
	if err := s.authorize(ctx, actor, customerID, OpProvision, ClassRead); err != nil {
		return TenantBrand{}, err
	}
	if s.brands == nil {
		return TenantBrand{}, fmt.Errorf("%w: no durable white-label store is attached", ErrForbidden)
	}
	brand, err := s.brands.TenantBrand(ctx, customerID)
	if err != nil {
		return TenantBrand{}, err
	}
	if brand == nil {
		return TenantBrand{TenantID: customerID, Revision: "0"}, nil
	}
	brand.TenantID, brand.Revision = customerID, brandRevision(brand)
	return *brand, nil
}

// ErrBrandDomainInvalid refuses a custom domain that is not a bindable public DNS host
// name (C0221).
var ErrBrandDomainInvalid = errors.New("provider: custom_domain must be a fully qualified DNS host name")

// ErrBrandDomainAdminOnly refuses a new or changed custom domain from an
// operator without Provider-admin authority (C0221).
var ErrBrandDomainAdminOnly = fmt.Errorf("%w: binding or changing custom_domain requires the %s permission; "+
	"send the brand with its current custom_domain to change the other fields", ErrForbidden, PermOperatorsAdmin)

// ErrBrandDomainReserved refuses a custom domain equal to one of the deployment's own
// console or sign-in host names: a per-customer brand must not take over the host every
// customer's users share (C0221).
var ErrBrandDomainReserved = errors.New("provider: custom_domain is a host name this deployment serves its own console on")

// reservedBrandHostSet lower-cases host names (or URLs) into a lookup set.
func reservedBrandHostSet(values []string) map[string]bool {
	out := map[string]bool{}
	for _, v := range values {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" {
			continue
		}
		if strings.Contains(v, "://") {
			u, err := url.Parse(v)
			if err != nil {
				continue
			}
			v = u.Hostname()
		} else if h, _, err := net.SplitHostPort(v); err == nil {
			v = h
		}
		if v = strings.TrimSuffix(v, "."); v != "" {
			out[v] = true
		}
	}
	return out
}

// validateBrandDomain accepts an empty domain (no custom host) or a fully qualified DNS
// host name: two or more LDH labels, no port, path, wildcard or IP literal, and not a
// loopback or link-local convention name. The brand resolver answers a public
// unauthenticated route by Host, so a value that can match the deployment's own console
// or an internal name must never be bindable. Deployment-specific reserved hosts and a
// DNS ownership proof are not checked here.
func validateBrandDomain(domain string) error {
	if domain == "" {
		return nil
	}
	if len(domain) > 253 || strings.HasSuffix(domain, ".") {
		return ErrBrandDomainInvalid
	}
	if net.ParseIP(domain) != nil {
		return ErrBrandDomainInvalid
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return ErrBrandDomainInvalid
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return ErrBrandDomainInvalid
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return ErrBrandDomainInvalid
			}
		}
	}
	// An all-numeric final label cannot be a public TLD and is how some parsers
	// read an IPv4 literal ("1.2.3.4", "0x7f.1").
	if last := labels[len(labels)-1]; last[0] >= '0' && last[0] <= '9' {
		return ErrBrandDomainInvalid
	}
	switch last := labels[len(labels)-1]; last {
	case "localhost", "local", "internal", "invalid", "lan", "home", "corp":
		return ErrBrandDomainInvalid
	}
	return nil
}
