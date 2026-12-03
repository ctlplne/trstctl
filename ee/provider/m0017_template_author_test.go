// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/eventspec"
)

type m0017Store struct {
	versions []TenantTemplate
	bindings []TemplateApplication
}

func (s m0017Store) TenantTemplateVersions(context.Context, string) ([]TenantTemplate, error) {
	return s.versions, nil
}
func (s m0017Store) TenantTemplates(context.Context) ([]TenantTemplate, error) { return nil, nil }
func (s m0017Store) TenantTemplateBinding(context.Context, string) (*TemplateApplication, error) {
	return nil, nil
}
func (s m0017Store) TenantTemplateBindings(context.Context, string) ([]TemplateApplication, error) {
	return s.bindings, nil
}

type m0017Baselines struct{ api.TenantBaselineService }

func (m0017Baselines) ValidateTenantBaseline(api.TenantBaseline) error { return nil }

type m0017Sink struct{ appends int }

func (s *m0017Sink) Append(context.Context, string, string, string, AuthorityEvent) (eventspec.Event, error) {
	s.appends++
	return eventspec.Event{}, errors.New("test: sink reached")
}

// TestM0017TemplateAuthorNeedsAuthorityOverBoundCustomers proves a templates:write
// operator with no delegation on a customer bound to the template cannot record a new
// version of it: that version is what another operator later applies to the customer.
func TestM0017TemplateAuthorNeedsAuthorityOverBoundCustomers(t *testing.T) {
	ctx := context.Background()
	bound := CustomerID("m0017-bound")
	sink := &m0017Sink{}
	baseline := api.TenantBaseline{Profiles: []api.BaselineProfile{{Name: "web"}}}
	svc := NewService(Config{License: providerLicense(t, 10), Store: NewMemStore(), Audit: &captureAudit{}, Clock: fixedClock(),
		Mutations: sink, Delegations: fullyDelegated("author", CustomerID("some-other-customer")),
		Templates: TemplateDeps{
			Store: m0017Store{
				versions: []TenantTemplate{{ID: "base", Version: 1, Name: "Base", Digest: "old"}},
				bindings: []TemplateApplication{{TenantID: bound, TemplateID: "base", Version: 1}},
			},
			Baselines: m0017Baselines{},
		}})
	_, err := svc.RecordTemplate(ctx, providerOperator("author"), TemplateRequest{ID: "base", Name: "Base", Baseline: baseline})
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("RecordTemplate by an operator with no authority over a bound customer = %v, want ErrForbidden", err)
	}
	if sink.appends != 0 {
		t.Fatalf("a template version was appended (%d) despite the refusal", sink.appends)
	}
}
