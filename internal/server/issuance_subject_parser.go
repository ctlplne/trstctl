// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
)

type platformIssuanceTenantKey struct{}

func withPlatformIssuanceTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, platformIssuanceTenantKey{}, tenantID)
}

func platformIssuanceTenant(ctx context.Context) string {
	if command, ok := ctx.Value(leafCommandContextKey{}).(leafCommand); ok {
		return command.tenantID
	}
	if tenantID, ok := ctx.Value(platformIssuanceTenantKey{}).(string); ok {
		return tenantID
	}
	return ""
}

// A signer must not trust tenant-authored profiles for name ownership. The
// operator's namespace grants are checked on every platform-CA CSR, including
// the licensed subject signer, before either receives the request.
func (s *Server) admitPlatformCSR(ctx context.Context, der []byte) error {
	info, _, err := inspectSubjectCSR(der, s.licensedCSRParser, s.licensedCSRInspector)
	if err != nil {
		return err
	}
	if s.store == nil {
		return errors.New("server: platform CA cannot authorize names without tenant state")
	}
	count, err := s.store.TenantCountUpToTwo(ctx)
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("server: platform CA requires a registered tenant")
	}
	tenantID := platformIssuanceTenant(ctx)
	shared, err := s.builtInCASharedAmong(ctx, func(context.Context) (int, error) { return count, nil })
	if err != nil {
		return err
	}
	if !shared {
		return nil // one-tenant evaluation retains its existing CSR contract
	}
	for _, raw := range info.URIs {
		scheme, _, _ := strings.Cut(raw, ":")
		if strings.EqualFold(scheme, "spiffe") {
			return orchestrator.BuiltInCANamesRefused("tenants share it, so it signs no SPIFFE workload identity; use the tenant's SPIFFE issuer")
		}
	}
	if tenantID == "" {
		return errors.New("server: shared platform CA issuance requires a tenant-bound command")
	}
	names := info.DNSNames
	if info.CommonName != "" {
		names = append([]string{info.CommonName}, names...)
	}
	if err := s.builtInCANames(ctx, tenantID, names); err != nil {
		return err
	}
	if len(info.IPAddresses)+len(info.EmailAddresses)+len(info.SmtpUTF8Mailboxes)+len(info.URIs) > 0 {
		return orchestrator.BuiltInCANamesRefused("tenants share it, so it signs DNS names only, no IP address, email address or URI; use a private or an external CA for them")
	}
	return nil
}

// builtInCANames refuses the names that are not assigned to the tenant.
func (s *Server) builtInCANames(ctx context.Context, tenantID string, names []string) error {
	assigned, err := s.dnsNames.For(ctx, tenantID)
	if err != nil {
		return err
	}
	if !assigned.Assigned() && len(assigned.Withdrawn) == 0 {
		return orchestrator.BuiltInCANamesRefused("more than one tenant shares it, and no DNS names are assigned to this organization. " +
			"Ask your provider or the deployment operator (ca.tenant_dns_namespaces) for them, or issue from a private or an external CA")
	}
	if len(names) == 0 {
		return orchestrator.BuiltInCANamesRefused("tenants share it, so the request needs a DNS name")
	}
	for _, name := range names {
		if assigned.Allows(name) {
			continue
		}
		if was := assigned.TakenAway(name); was != "" {
			return orchestrator.BuiltInCANamesRefused(fmt.Sprintf("%q is below %q, which was taken away from the DNS names of this organization, "+
				"so nothing more is issued or renewed for it. Ask your provider to permit it again", name, was))
		}
		return orchestrator.BuiltInCANamesRefused(fmt.Sprintf("%q is outside the DNS names assigned to this organization "+
			"(by your provider or in ca.tenant_dns_namespaces)", name))
	}
	return nil
}

// builtInCAShared reports whether the built-in issuing CA signs only assigned names: with
// more than one tenant, or as soon as any name is assigned.
func (s *Server) builtInCAShared(ctx context.Context) (bool, error) {
	return s.builtInCASharedAmong(ctx, s.store.TenantCountUpToTwo)
}

// builtInCASharedAmong is builtInCAShared for a caller that says how to count the tenants,
// so that one which has just counted them does not ask a second time.
func (s *Server) builtInCASharedAmong(ctx context.Context, tenants func(context.Context) (int, error)) (bool, error) {
	assigned, err := s.dnsNames.Assigned(ctx)
	if err != nil || assigned {
		return assigned, err
	}
	count, err := tenants(ctx)
	return count > 1, err
}

// builtInCAIsOneOrganizations is true only when the store says so: in doubt a list keeps
// its scope.
func (s *Server) builtInCAIsOneOrganizations() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shared, err := s.builtInCAShared(ctx)
	return err == nil && !shared
}

// inspectSubjectCSR verifies possession before returning any attributes used by
// endpoint admission. Classical requests may also carry a hybrid proof: a valid
// classical signature must not conceal an invalid post-quantum proof extension.
// Missing runtime support refuses a pure request rather than replacing its key.
func inspectSubjectCSR(der []byte, parser LicensedCSRParser, inspector LicensedCSRInspector) (crypto.CSRInfo, bool, error) {
	info, coreErr := crypto.InspectCSR(der)
	if coreErr == nil {
		if inspector != nil {
			pqc, err := inspector(der, info)
			if err != nil {
				return crypto.CSRInfo{}, false, err
			}
			return info, pqc, nil
		}
		return info, false, nil
	}
	if parser != nil {
		info, recognized, err := parser(der)
		if err != nil {
			return crypto.CSRInfo{}, recognized, err
		}
		if recognized {
			return info, true, nil
		}
	}
	return crypto.CSRInfo{}, false, coreErr
}

func (d *issuanceDispatcher) inspectSubjectCSR(der []byte) (crypto.CSRInfo, error) {
	info, _, err := inspectSubjectCSR(der, d.parseSubjectCSR, d.inspectHybridSubjectCSR)
	return info, err
}
