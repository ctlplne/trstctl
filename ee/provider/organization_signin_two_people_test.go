// SPDX-License-Identifier: LicenseRef-trstctl-EE

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	corestore "trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/tenantnames"
)

// newTwoPersonLab is newTakeOnLab with the rule of two people switched on.
func newTwoPersonLab(t *testing.T, customers ...string) *takeOnLab {
	t.Helper()
	ctx := t.Context()
	st, source := isolatedProviderSource(t)
	projection := NewAuthorityProjection(st)
	deps := server.Deps{Store: st, LicensedProjectionOptions: []projections.Option{projections.WithEventProjection(projection)}}
	source.OpenForServer(t, &deps)
	log := deps.Log
	projection.log = log
	sink := NewEventMutationSink(log, projection)
	lab := &takeOnLab{t: t, st: st, log: log, shared: newTestIdP(t), proofs: map[string]string{}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lab.url = "http://" + listener.Addr().String()
	lic := providerLicense(t, 10)
	names := NewDNSNames(st, sink, lic, nil, server.IssuingCAID())
	lab.dns = names
	names.LookupTXT = func(_ context.Context, record string) ([]string, error) {
		return nil, &net.DNSError{Err: "no such host", Name: record, IsNotFound: true}
	}
	shared := config.OIDC{Enabled: true, Issuer: lab.shared.URL, ClientID: "trstctl", RedirectURI: lab.url + "/auth/callback",
		GroupsClaim: "groups", SessionSecretFile: filepath.Join(t.TempDir(), "session.secret"),
		TenantMappings: []config.TenantMapping{{Group: "house-admins", TenantID: corestore.ZeroUUID, Roles: []string{"admin"}}}}
	lab.signIns = NewSignIns(st, sink, lic, shared, "")
	ids := make([]string, 0, len(customers))
	for _, slug := range customers {
		ids = append(ids, CustomerID(slug))
	}
	deps.RecordedNames, deps.SignInSource, deps.OIDC, deps.PublicOrigin = names, lab.signIns, shared, lab.url
	deps.AuthLocal = config.AuthLocal{Enabled: true, MaxConcurrentHashes: 4}
	deps.AuthSessionSecretFile = shared.SessionSecretFile
	deps.AuthHTTPClient = lab.shared.Client()
	deps.RequireApproval, deps.RequiredApprovals = true, 1 // the only difference
	deps.ProviderHandlerFactory = func(o *orchestrator.Orchestrator, services api.ProviderTenantServices) (http.Handler, error) {
		lab.orch = o
		return NewHandler(Config{
			License: lic, Store: NewPGStore(st), Mutations: sink, Names: names, SignIns: lab.signIns, TenantPermissions: NewPGStore(st),
			Invitations: services, Activity: NewEventLogActivitySource(log),
			Authenticator: stubAuth{accept: templateOperatorCredential},
			Delegations:   fullyDelegated("op-1", ids...),
			Templates:     TemplateDeps{Store: NewPGStore(st), Baselines: services, RegisterTenant: o.RegisterTenant},
		}), nil
	}
	srv, err := server.Build(ctx, deps)
	if err != nil {
		t.Fatal(err)
	}
	lab.handler = srv.Handler()
	web := &httptest.Server{Listener: listener, Config: &http.Server{Handler: lab.handler, ReadHeaderTimeout: time.Minute}}
	web.Start()
	t.Cleanup(func() { web.Close(); _ = srv.Shutdown(context.Background()) })
	for _, slug := range customers {
		lab.provider(http.MethodPost, "/provider/v1/tenants", ProvisionRequest{Slug: slug, Name: slug}, http.StatusCreated)
		if err := lab.orch.RegisterTenant(ctx, CustomerID(slug), slug, "register-"+slug); err != nil {
			t.Fatal(err)
		}
	}
	return lab
}

// change is one change by the person who is signed in.
func (b *browser) change(method, path, key string, body any) (int, string) {
	b.lab.t.Helper()
	raw := []byte{}
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			b.lab.t.Fatal(err)
		}
	}
	headers := map[string]string{"Content-Type": "application/json", "Idempotency-Key": key, "Origin": b.lab.url}
	if csrf := b.cookies["trstctl_csrf"]; csrf != nil {
		headers["X-CSRF-Token"] = csrf.Value
	}
	code, out, _ := b.do(method, path, string(raw), headers)
	return code, out
}

// With two people required, nobody makes an administrator alone. An administrator who points
// the organization's sign-in at an identity provider of their own does, and the new
// administrator then approves what the first one asks for.
func TestOrganizationSignInNeedsASecondPersonToMakeAnAdministrator(t *testing.T) {
	lab := newTwoPersonLab(t, "take-acme")
	acme := CustomerID("take-acme")
	own, alices := newTestIdP(t), newTestIdP(t)
	path := "/provider/v1/tenants/" + acme + "/sign-in"
	test := "/auth/login?organization=" + acme + "&test=1"
	lab.provider(http.MethodPut, path, groupsOf("own", own.URL, "acme-admins"), http.StatusOK)
	lab.browser().sso(test, own, "alice", "acme-admins")
	lab.provider(http.MethodPost, path+"/switch-on", nil, http.StatusOK)
	signIn := func(idp *testIdP, subject, group string) *browser {
		b := lab.browser()
		b.sso("/auth/login?organization="+acme, idp, subject, group)
		if tenant, roles := b.tenant(); tenant != acme || !slices.Contains(roles, "admin") {
			t.Fatalf("%s signed in to %q with %v", subject, tenant, roles)
		}
		return b
	}
	alice := signIn(own, "alice", "acme-admins")
	signIn(own, "bob", "acme-admins")
	signIn(own, "carol", "acme-admins")

	// The rule holds: a new administrator needs a second person.
	grant := map[string]any{"display_name": "Friend", "email": "friend@example.test", "roles": []string{"admin"}, "reason": "help"}
	code, body := alice.change(http.MethodPut, "/api/v1/access/members/friend", "grant-1", grant)
	if code != http.StatusForbidden || !strings.Contains(body, "approval_required") {
		t.Fatalf("control: a grant of admin by one person = %d %s", code, body)
	}
	found := regexp.MustCompile(`request_id=(\S+) intent_digest=(sha256:[0-9a-f]{64})`).FindStringSubmatch(body)
	if len(found) != 3 {
		t.Fatalf("no request in %s", body)
	}
	t.Logf("control: alice alone cannot make an administrator: %d", code)

	// alice alone: her own identity provider, tested by her, switched on by her.
	draft := map[string]any{"issuer": alices.URL, "client_id": "trstctl", "groups": []map[string]any{{"group": "x", "roles": []string{"admin"}}}}
	if code, body := alice.change(http.MethodPut, "/api/v1/tenant/sign-in", "sign-in-1", draft); code != http.StatusOK {
		t.Fatalf("draft = %d %s", code, body)
	}
	lab.browser().sso(test, alices, "mallory", "x")
	code, body = alice.change(http.MethodPost, "/api/v1/tenant/sign-in/switch-on", "sign-in-2", nil)
	if code != http.StatusOK {
		if code != http.StatusForbidden || !strings.Contains(body, "approval_required") {
			t.Fatalf("switch on by one person = %d %s", code, body)
		}
		// A second person reads where people will sign in and which group gets what, and
		// after they agreed the same command switches it on. So does the provider's.
		asked := regexp.MustCompile(`request_id=(\S+) intent_digest=(sha256:[0-9a-f]{64})`).FindStringSubmatch(body)
		bob := signIn(own, "bob", "acme-admins")
		_, queue, _ := bob.do(http.MethodGet, "/api/v1/approval-requests?limit=100", "", nil)
		for _, want := range []string{alices.URL, "x gets the roles: admin"} {
			if !strings.Contains(queue, want) {
				t.Errorf("the approver does not read %q: %s", want, queue)
			}
		}
		if code, body = bob.change(http.MethodPost, "/api/v1/approval-requests/"+asked[1]+"/approvals", "approve-sign-in", map[string]any{"intent_digest": asked[2]}); code != http.StatusOK {
			t.Fatalf("approve = %d %s", code, body)
		}
		if code, body = alice.change(http.MethodPost, "/api/v1/tenant/sign-in/switch-on", "sign-in-2", nil); code != http.StatusOK {
			t.Fatalf("switch on after the second person = %d %s", code, body)
		}
		// The provider may not do it alone either, now that the customer's people hold it.
		// The customer lets its provider decide who gets in, so that the provider gets as far
		// as the switching on.
		if code, body = alice.change(http.MethodPut, "/api/v1/tenant/provider-permissions", "let-enroll",
			map[string]any{"operations": map[string]string{"enroll": "allow"}}); code >= 300 {
			// alice signed in through the replaced provider and keeps the session.
			t.Fatalf("allow enroll = %d %s", code, body)
		}
		next := newTestIdP(t)
		lab.provider(http.MethodPut, path, groupsOf("own", next.URL, "their-admins"), http.StatusOK)
		lab.browser().sso(test, next, "dora", "their-admins")
		refused := templateRequest(t, lab.handler, http.MethodPost, path+"/switch-on", "provider-switch", nil)
		if refused.Code != http.StatusForbidden || !strings.Contains(refused.Body.String(), "approval_required") {
			t.Errorf("the provider's switch on = %d %s", refused.Code, refused.Body.String())
		}
		return
	}
	mallory := signIn(alices, "mallory", "x")
	t.Error("one administrator alone replaced the sign-in, and mallory from alice's own identity provider is an administrator")

	code, body = mallory.change(http.MethodPost, "/api/v1/approval-requests/"+found[1]+"/approvals", "approve-1", map[string]any{"intent_digest": found[2]})
	t.Logf("mallory approves alice's request: %d %s", code, body)
	code, body = alice.change(http.MethodPut, "/api/v1/access/members/friend", "grant-1", grant)
	if code == http.StatusOK {
		t.Errorf("alice's grant of admin, approved by mallory = %d %s", code, body)
	} else {
		t.Logf("alice's grant after mallory = %d %s", code, body)
	}
}

// A customer learns which domains other customers of the provider hold: the answer "taken"
// comes before the question whether the customer runs the domain.
func TestADomainIsTakenOnlyForWhoeverRunsIt(t *testing.T) {
	lab := newTwoPersonLab(t, "take-elm", "take-fir")
	elm, fir := CustomerID("take-elm"), CustomerID("take-fir")
	lab.provider(http.MethodPost, "/provider/v1/tenants/"+fir+"/dns-names", map[string]string{"name": "fir.example.test", "reason_without_proof": "x"}, http.StatusOK)
	free := lab.dns.Ask(t.Context(), elm, "free.example.test", "eve", "ask-1")
	taken := lab.dns.Ask(t.Context(), elm, "www.fir.example.test", "eve", "ask-2")
	if free == nil || taken == nil {
		t.Fatalf("asked without a proof: %v, %v", free, taken)
	}
	for _, err := range []error{free, taken} {
		if !errors.Is(err, tenantnames.ErrUnproven) || errors.Is(err, tenantnames.ErrTaken) {
			t.Errorf("without a proof the answer is about the proof alone: %v", err)
		}
	}
}

// "It never turns false again" (internal/store/provider_invitation.go): once a customer's own
// people hold it, its provider makes no administrator any more. The marks go with the erasure
// of the person they stand on.
func TestAnErasureDoesNotGiveTheCustomerBackToItsProvider(t *testing.T) {
	lab := newTakeOnLab(t, "take-gorse") // one person may erase here
	gorse := CustomerID("take-gorse")
	own := newTestIdP(t)
	path := "/provider/v1/tenants/" + gorse
	draft := groupsOf("own", own.URL, "admins")
	draft["groups"] = []map[string]any{{"group": "admins", "roles": []string{"admin"}}, {"group": "ops", "roles": []string{"operator"}}}
	lab.provider(http.MethodPut, path+"/sign-in", draft, http.StatusOK)
	lab.browser().sso("/auth/login?organization="+gorse+"&test=1", own, "alice", "admins")
	lab.provider(http.MethodPost, path+"/sign-in/switch-on", nil, http.StatusOK)
	lab.browser().sso("/auth/login?organization="+gorse, own, "alice", "admins")
	bob := lab.browser()
	bob.sso("/auth/login?organization="+gorse, own, "bob", "ops")
	if tenant, roles := bob.tenant(); tenant != gorse || !slices.Contains(roles, "operator") {
		t.Fatalf("bob signed in to %q with %v", tenant, roles)
	}
	lab.provider(http.MethodPost, path+"/administrator-invitation", AdministratorInvitationRequest{Username: "provider.person"}, http.StatusConflict)
	lab.provider(http.MethodPut, path+"/sign-in", draft, http.StatusForbidden)

	// alice has left, and bob erases alice's personal data.
	code, body := bob.change(http.MethodPost, "/api/v1/privacy/subject-erasures/preview", "preview", map[string]string{"subject": "alice", "reason": "left"})
	var review struct {
		Request map[string]any `json:"normalized_request"`
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &review) != nil {
		t.Fatalf("preview of the erasure = %d %s", code, body)
	}
	if code, body = bob.change(http.MethodPost, "/api/v1/privacy/subject-erasures", "erase", review.Request); code >= 300 {
		t.Fatalf("erasure = %d %s", code, body)
	}
	if rec := templateRequest(t, lab.handler, http.MethodPost, path+"/administrator-invitation", "invite-again", AdministratorInvitationRequest{Username: "provider.person"}); rec.Code == http.StatusCreated {
		t.Errorf("the provider makes itself an administrator of an organization whose own people work in it: %d", rec.Code)
	}
	if rec := templateRequest(t, lab.handler, http.MethodPut, path+"/sign-in", "sign-in-again", draft); rec.Code == http.StatusOK {
		t.Errorf("the provider changes who can sign in without the customer's leave: %d", rec.Code)
	}
}

// A provider that may only configure switches the sign-in of a held customer off, and may not
// switch it on again. Nobody of the customer can sign in to allow it.
func TestAProviderCannotSwitchOffASignInItCouldNotSwitchOn(t *testing.T) {
	lab := newTakeOnLab(t, "take-heath")
	heath := CustomerID("take-heath")
	own := newTestIdP(t)
	path := "/provider/v1/tenants/" + heath + "/sign-in"
	lab.provider(http.MethodPut, path, groupsOf("own", own.URL, "admins"), http.StatusOK)
	lab.browser().sso("/auth/login?organization="+heath+"&test=1", own, "alice", "admins")
	lab.provider(http.MethodPost, path+"/switch-on", nil, http.StatusOK)
	lab.browser().sso("/auth/login?organization="+heath, own, "alice", "admins")
	off := templateRequest(t, lab.handler, http.MethodDelete, path, "off", nil)
	code, _, header := lab.browser().do(http.MethodGet, "/auth/login?organization="+heath, "", nil)
	back := templateRequest(t, lab.handler, http.MethodPut, path, "back", groupsOf("own", own.URL, "admins"))
	if off.Code == http.StatusOK && !strings.HasPrefix(header.Get("Location"), own.URL) && back.Code == http.StatusForbidden {
		t.Errorf("switched off by the provider: %d; alice's next sign-in: %d %q; the provider's repair: %d %s", off.Code, code, header.Get("Location"), back.Code, back.Body.String())
	}
}
