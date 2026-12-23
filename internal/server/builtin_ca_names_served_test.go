// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/hostadmin"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/tenantnames"
)

const secondTenantID = "22222222-2222-4222-8222-222222222222"

type builtInCARequests struct {
	t     *testing.T
	h     *servedHarness
	token string
	owner string
	box   *orchestrator.Outbox
}

func newBuiltInCARequests(t *testing.T, opts ...func(*Deps)) *builtInCARequests {
	t.Helper()
	h := newOperatingServedHarness(t, config.Protocols{}, opts...)
	r := &builtInCARequests{t: t, h: h, box: orchestrator.NewOutbox(h.store, orchestrator.WithCallBoundedDestinations(callBoundedOutboxDestinationNames()...)),
		token: seedScopedToken(t, h.store, h.tenant, "owners:write", "identities:read", "identities:write", "certs:read", "certs:issue")}
	r.owner = servedCreateID(t, h, r.token, "names-owner", "/api/v1/owners", map[string]any{"kind": "service", "name": "names-owner"})
	return r
}

func (r *builtInCARequests) identity(name string) string {
	return servedCreateID(r.t, r.h, r.token, "identity-"+name, "/api/v1/identities", map[string]any{"kind": "x509_certificate", "name": name, "owner_id": r.owner})
}

func (r *builtInCARequests) issue(id, csr string) (int, string) {
	body := map[string]any{"to": "issued"}
	if csr != "" {
		body["subject_csr_pem"] = csr
	}
	status, answer := secretsReqKey(r.t, r.h, http.MethodPost, "/api/v1/identities/"+id+"/transitions", r.token, "issue-"+id+crypto.SHA256Hex([]byte(csr))[:8], body)
	return status, string(answer)
}

func (r *builtInCARequests) sign() {
	r.t.Helper()
	did, err := r.box.DispatchOneScoped(r.t.Context(), r.h.srv.obHandler, orchestrator.DestinationScope{IncludeDestinations: []string{"ca.issue"}})
	if err != nil || !did {
		r.t.Fatalf("sign: did=%t err=%v", did, err)
	}
}

func (r *builtInCARequests) state(id string) (status, reason string) {
	r.t.Helper()
	code, body := secretsReq(r.t, r.h, http.MethodGet, "/api/v1/identities/"+id, r.token, nil)
	var got struct {
		Status string `json:"status"`
		Reason string `json:"issuance_failure_code"`
	}
	if err := json.Unmarshal(body, &got); err != nil || code != http.StatusOK {
		r.t.Fatalf("read the identity: %d %s %v", code, body, err)
	}
	return got.Status, got.Reason
}

// Tenants share the built-in issuing CA, so with a second tenant it signs only names the
// operator assigned. The request that cannot succeed is refused with that reason before it
// is recorded, and one that was already accepted ends at its first attempt with it. Both
// used to be accepted, retried for eight minutes and then called an exhausted delivery.
func TestServedUnassignedNamesAreRefusedAtOnce(t *testing.T) {
	r := newBuiltInCARequests(t)
	accepted, later := r.identity("accepted.example.test"), r.identity("later.example.test")
	if status, body := r.issue(accepted, ""); status != http.StatusOK {
		t.Fatalf("issue with one tenant: %d %s", status, body)
	}
	registerServedTenantID(t, r.h, secondTenantID, "Second")

	r.sign()
	if status, reason := r.state(accepted); status != "issuance_failed" || reason != "builtin_ca_names_refused" {
		t.Fatalf("the accepted request reads %q %q after one attempt, want its refusal", status, reason)
	}

	code, plan := secretsReq(t, r.h, http.MethodPost, "/api/v1/identities/"+later+"/transitions/preview", r.token, map[string]any{"to": "issued"})
	if code != http.StatusOK || !strings.Contains(string(plan), "ca.tenant_dns_namespaces") || !strings.Contains(string(plan), `"ready":false`) {
		t.Fatalf("the preview does not refuse: %d %s", code, plan)
	}
	status, body := r.issue(later, "")
	if status != http.StatusConflict || !strings.Contains(body, `"code":"builtin_ca_names_refused"`) || !strings.Contains(body, "ca.tenant_dns_namespaces") {
		t.Fatalf("issue without assigned names: %d %s", status, body)
	}
	if status, _ := r.state(later); status != "requested" {
		t.Fatalf("a refused request changed the identity to %q", status)
	}
}

// With assigned names a request is judged by the names its certificate would carry.
func TestServedAssignedNamesDecideByTheRequestedNames(t *testing.T) {
	r := newBuiltInCARequests(t, func(d *Deps) {
		d.TenantDNSNamespaces = tenantnames.Grants{servedTestTenant: {"shop.example.test"}}
	})
	csr := func(name string) string { return string(subjectCSR(t, name, name)) }

	inside, outside := r.identity("www.shop.example.test"), r.identity("www.bank.example.test")
	if status, body := r.issue(inside, ""); status != http.StatusOK {
		t.Fatalf("an assigned name: %d %s", status, body)
	}
	if status, body := r.issue(outside, ""); status != http.StatusConflict || !strings.Contains(body, "www.bank.example.test") {
		t.Fatalf("a name outside the assignment: %d %s", status, body)
	}
	label := r.identity("payment gateway")
	if status, body := r.issue(label, csr("pay.bank.example.test")); status != http.StatusConflict || !strings.Contains(body, "pay.bank.example.test") {
		t.Fatalf("a request for a name outside the assignment: %d %s", status, body)
	}
	if status, body := r.issue(label, csr("pay.shop.example.test")); status != http.StatusOK {
		t.Fatalf("a request for an assigned name under another label: %d %s", status, body)
	}
}

// Registering the second tenant is what ended the first one's renewals. The command says so
// and refuses, unless there is nothing to lose or the operator accepts it.
func TestASecondTenantIsRefusedWhileItWouldStopTheFirst(t *testing.T) {
	r := newBuiltInCARequests(t)
	register := func(allow bool) error {
		_, raw, err := r.h.srv.runHostCommand(t.Context(), &config.Config{}, hostadmin.Request{
			Operation: hostadmin.TokenCreate, IdempotencyKey: uuid.NewString(), TenantID: secondTenantID, TenantName: "Second",
			Subject: "second", Scopes: []string{"certs:read"}, AllowUnassignedNames: allow,
		})
		clear(raw)
		return err
	}
	live := r.identity("live.example.test")
	if status, body := r.issue(live, ""); status != http.StatusOK {
		t.Fatalf("issue: %d %s", status, body)
	}
	r.sign()

	err := register(false)
	if !errors.Is(err, api.ErrUnassignedTenantNames) || !strings.Contains(err.Error(), "1 live certificates") || !strings.Contains(err.Error(), "--allow-unassigned-names") {
		t.Fatalf("registering a second tenant = %v, want a refusal that names what would stop", err)
	}
	if _, err := r.h.store.GetTenant(t.Context(), secondTenantID); err == nil {
		t.Fatal("the refused command registered the tenant")
	}
	if err := register(true); err != nil {
		t.Fatalf("registering it knowingly: %v", err)
	}
}
