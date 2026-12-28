// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/tenantnames"
)

// The events of a customer's DNS names. Each is one event in the customer's history, and the
// provider's activity shows it too.
const (
	EventDNSNamePermitted = "provider.dns_name_permitted"
	EventDNSNameRequested = "provider.dns_name_requested"
	EventDNSNameWithdrawn = "provider.dns_name_withdrawn"
)

// DNSNameChange is the name that one of these events is about.
type DNSNameChange struct {
	Name string `json:"name"`
	// Proven says whether the TXT record was there when the event was written.
	Proven bool `json:"proven,omitempty"`
	// Reason is why a provider permitted the name without the record.
	Reason string `json:"reason,omitempty"`
}

// DNSNamePermit is a provider's request to permit a name.
type DNSNamePermit struct {
	Name string `json:"name"`
	// Reason permits the name without the proof, and is recorded.
	Reason string `json:"reason_without_proof,omitempty"`
}

var (
	// errDNSNameFixed is a name of the settings file, which only the deployment operator changes.
	errDNSNameFixed = errors.New("this name is set in the settings file; the deployment operator changes it there (ca.tenant_dns_namespaces)")
	// errDNSNameUnknown is a name that the customer neither holds nor asked for.
	errDNSNameUnknown = errors.New("the customer neither holds nor asked for this name")
)

const maxUnprovenReason = 300

// checkCustomerName looks up the TXT record of one name now.
func (s *Service) checkCustomerName(ctx context.Context, actor Operator, tenantID, name string) (CustomerNames, error) {
	named, audit, err := s.changeCustomerName(ctx, actor, tenantID)
	if err != nil {
		return CustomerNames{}, err
	}
	name, err = tenantnames.Normalize(name)
	if err != nil {
		return CustomerNames{}, operatorInput(err)
	}
	names, err := s.names.list(ctx, tenantID)
	if err != nil {
		return CustomerNames{}, err
	}
	i := slices.IndexFunc(names, func(n DNSName) bool { return n.Name == name })
	if i < 0 {
		return CustomerNames{}, errDNSNameUnknown
	}
	if err := s.names.check(named, tenantID, names[i], mutationKeyFromContext(ctx), audit); err != nil {
		return CustomerNames{}, err
	}
	return s.names.customer(ctx, tenantID)
}

// CustomerNames is what the built-in CA may certify for a customer.
type CustomerNames struct {
	// FixedNames come from the settings file and cannot be changed here.
	FixedNames []string  `json:"fixed_names"`
	Names      []DNSName `json:"names"`
	Requested  []DNSName `json:"requested"`
}

// CustomerNameWithdrawal answers taking a name away. Nothing is revoked.
type CustomerNameWithdrawal struct {
	CustomerNames
	// Certificates hold a name that is no longer allowed: they stay valid until they end, and
	// their renewal is refused.
	Certificates []NameHolder `json:"certificates"`
}

// NameHolder is a live certificate of the built-in CA.
type NameHolder struct {
	ID       string    `json:"id"`
	Subject  string    `json:"subject"`
	DNSNames []string  `json:"dns_names"`
	NotAfter time.Time `json:"not_after"`
}

func (d *DNSNames) customer(ctx context.Context, tenantID string) (CustomerNames, error) {
	out := CustomerNames{FixedNames: append([]string{}, d.File[tenantID]...), Names: []DNSName{}, Requested: []DNSName{}}
	names, err := d.list(ctx, tenantID)
	for _, n := range names {
		switch n.State {
		case dnsNameHeld:
			out.Names = append(out.Names, n)
		case dnsNameRequested:
			out.Requested = append(out.Requested, n)
		}
	}
	return out, err
}

func (d *DNSNames) permit(ctx context.Context, tenantID, name, reason, key string, audit AuditEvent) error {
	if slices.Contains(d.File[tenantID], name) {
		return errDNSNameFixed
	}
	// The lookup runs before the other Provider changes are held back.
	proven, lookupErr := d.proven(ctx, tenantID, name)
	return d.ordered(ctx, func(ctx context.Context) error {
		if err := d.conflict(ctx, tenantID, name); err != nil {
			return err
		}
		if !proven && reason == "" {
			return errors.Join(lookupErr, unproven(tenantID, name))
		}
		change := DNSNameChange{Name: name, Proven: proven}
		if !proven {
			change.Reason = reason
		}
		return d.appendChange(ctx, EventDNSNamePermitted, tenantID, change, key, audit)
	})
}

// withdraw takes a name away or closes a request for it, and lists the certificates that
// hold it.
func (d *DNSNames) withdraw(ctx context.Context, tenantID, name, key string, audit AuditEvent) ([]NameHolder, error) {
	if slices.Contains(d.File[tenantID], name) {
		return nil, errDNSNameFixed
	}
	names, err := d.list(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	// A repeat of a withdrawal answers again, so that the list of certificates is not lost.
	i := slices.IndexFunc(names, func(n DNSName) bool { return n.Name == name })
	if i < 0 {
		return nil, errDNSNameUnknown
	}
	if names[i].State != dnsNameWithdrawn {
		if err := d.append(ctx, EventDNSNameWithdrawn, tenantID, name, key, audit); err != nil {
			return nil, err
		}
	}
	return d.holders(ctx, tenantID, name)
}

// holders lists the live certificates of the built-in CA with a name below domain that the
// customer may no longer have.
func (d *DNSNames) holders(ctx context.Context, tenantID, domain string) ([]NameHolder, error) {
	allowed, err := (tenantnames.Book{File: d.File, Records: d}).For(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	lost := func(name string) bool {
		return tenantnames.Overlaps(strings.TrimPrefix(strings.ToLower(name), "*."), domain) && !allowed.Allows(name)
	}
	out := []NameHolder{}
	err = d.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT c.id::text, c.subject, c.sans, c.not_after FROM ca_issued_certs AS issued
			  JOIN certificates AS c ON c.tenant_id = issued.tenant_id AND c.serial = issued.serial
			 WHERE issued.tenant_id = $1 AND issued.ca_id = $2 AND issued.revoked_at IS NULL
			   AND c.status = 'active' AND c.not_after > now() ORDER BY c.not_after, c.id`, tenantID, d.CAID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c NameHolder
			if err := rows.Scan(&c.ID, &c.Subject, &c.DNSNames, &c.NotAfter); err != nil {
				return err
			}
			if slices.ContainsFunc(c.DNSNames, lost) || lost(c.Subject) {
				out = append(out, c)
			}
		}
		return rows.Err()
	})
	return out, err
}

func (s *Service) customerNames(ctx context.Context, actor Operator, tenantID string) (CustomerNames, error) {
	if s.names == nil {
		return CustomerNames{}, ErrNotFound
	}
	if err := s.authorize(ctx, actor, tenantID, OpRead, ClassRead); err != nil {
		return CustomerNames{}, err
	}
	return s.names.customer(ctx, tenantID)
}

func (s *Service) changeCustomerName(ctx context.Context, actor Operator, tenantID string) (context.Context, AuditEvent, error) {
	if s.names == nil || s.names.mutations == nil {
		return nil, AuditEvent{}, ErrNotFound
	}
	return s.changeCustomerSetup(ctx, actor, tenantID)
}

// changeCustomerSetup checks the operator and the customer, and returns the record of who
// acts and a context that names them in the customer's history.
func (s *Service) changeCustomerSetup(ctx context.Context, actor Operator, tenantID string) (context.Context, AuditEvent, error) {
	audit := AuditEvent{OperatorID: actor.ID, OperatorEmail: actor.Email}
	if err := s.authorize(ctx, actor, tenantID, OpProvision, ClassConfigure); err != nil {
		return nil, audit, err
	}
	tenant, err := s.store.Tenant(ctx, tenantID)
	if err != nil {
		return nil, audit, err
	}
	if tenant.Status != TenantActive {
		return nil, audit, fmt.Errorf("%w: customer %s is %s", ErrTenantStateConflict, tenantID, tenant.Status)
	}
	named := events.ContextWithActor(ctx, events.Actor{Subject: "provider:" + firstNonEmptyString(actor.Email, actor.ID), Roles: []string{"provider:" + string(actor.Role)}})
	return named, audit, nil
}

func (s *Service) permitCustomerName(ctx context.Context, actor Operator, tenantID, name, reason string) (CustomerNames, error) {
	named, audit, err := s.changeCustomerName(ctx, actor, tenantID)
	if err != nil {
		return CustomerNames{}, err
	}
	name, err = tenantnames.Normalize(name)
	if err != nil {
		return CustomerNames{}, operatorInput(err)
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > maxUnprovenReason {
		return CustomerNames{}, operatorInput(fmt.Errorf("give a reason of at most %d characters", maxUnprovenReason))
	}
	if err := s.names.permit(named, tenantID, name, reason, mutationKeyFromContext(ctx), audit); err != nil {
		return CustomerNames{}, s.nameError(ctx, actor, err)
	}
	return s.names.customer(ctx, tenantID)
}

func (s *Service) withdrawCustomerName(ctx context.Context, actor Operator, tenantID, name string) (CustomerNameWithdrawal, error) {
	var out CustomerNameWithdrawal
	named, audit, err := s.changeCustomerName(ctx, actor, tenantID)
	if err != nil {
		return out, err
	}
	name, err = tenantnames.Normalize(name)
	if err != nil {
		return out, operatorInput(err)
	}
	if out.Certificates, err = s.names.withdraw(named, tenantID, name, mutationKeyFromContext(ctx), audit); err != nil {
		return out, err
	}
	out.CustomerNames, err = s.names.customer(ctx, tenantID)
	return out, err
}

// nameError says who may resolve a conflict. The other customer is named only to an operator
// who may read it.
func (s *Service) nameError(ctx context.Context, actor Operator, err error) error {
	var conflict dnsNameConflict
	if !errors.As(err, &conflict) {
		return err
	}
	who := "a provider administrator can see which customer holds it and take it away there"
	if conflict.fromFile {
		who = "the settings file gives it to another customer; the deployment operator changes that (ca.tenant_dns_namespaces)"
	} else if s.authorizeQuiet(ctx, actor, conflict.other, OpRead, ClassRead) == nil {
		who = "customer " + conflict.other + " holds it; take it away there first"
	}
	return fmt.Errorf("%w: %s", conflict, who)
}

// customerNameRoute splits /provider/v1/tenants/{id}/dns-names[/{name}].
func customerNameRoute(path string) (tenantID, name string, ok bool) {
	rest, ok := strings.CutPrefix(strings.TrimSuffix(path, "/check"), "/provider/v1/tenants/")
	if !ok {
		return "", "", false
	}
	tenantID, rest, ok = strings.Cut(rest, "/")
	if !ok || tenantID == "" {
		return "", "", false
	}
	if rest == "dns-names" {
		return tenantID, "", true
	}
	name, ok = strings.CutPrefix(rest, "dns-names/")
	if !ok || name == "" || strings.Contains(name, "/") {
		return "", "", false
	}
	name, err := url.PathUnescape(name)
	return tenantID, name, err == nil
}

func (h *handler) serveCustomerNames(w http.ResponseWriter, r *http.Request, tenantID, name string) {
	op, ok := h.operatorFromRequest(r)
	if !ok {
		writeProviderError(w, ErrProviderUnauthenticated)
		return
	}
	var out any
	var err error
	switch {
	case r.Method == http.MethodGet && name == "":
		out, err = h.svc.customerNames(r.Context(), op, tenantID)
	case r.Method == http.MethodPost && name != "" && strings.HasSuffix(r.URL.Path, "/check"):
		if r, ok = h.withMutationKey(w, r); !ok {
			return
		}
		out, err = h.svc.checkCustomerName(r.Context(), op, tenantID, name)
	case r.Method == http.MethodPost && name == "":
		if r, ok = h.withMutationKey(w, r); !ok {
			return
		}
		var body DNSNamePermit
		if err := decodeProviderBody(r, &body); err != nil {
			writeProviderError(w, operatorInput(err))
			return
		}
		out, err = h.svc.permitCustomerName(r.Context(), op, tenantID, body.Name, body.Reason)
	case r.Method == http.MethodDelete && name != "":
		if r, ok = h.withMutationKey(w, r); !ok {
			return
		}
		out, err = h.svc.withdrawCustomerName(r.Context(), op, tenantID, name)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		writeProviderError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
