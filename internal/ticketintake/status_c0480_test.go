// SPDX-License-Identifier: BUSL-1.1

package ticketintake

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// C0480: the status read asks who opened and who asked for each ticket, and a
// second read asks who approved the tickets reported as approved, and no others.
func TestC0480StatusReadNamesRequestersAndApprovers(t *testing.T) {
	intent := statusIntent()
	endpoint, err := StatusEndpoint(intent)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(endpoint)
	if got := u.Query().Get("sysparm_fields"); got != "sys_id,number,approval,state,opened_by.user_name,opened_by.email,requested_by.user_name,requested_by.email" {
		t.Fatalf("status fields = %s", got)
	}
	catalog := intent
	catalog.SNTable = "sc_req_item"
	endpoint, err = StatusEndpoint(catalog)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(endpoint); !strings.Contains(u.Query().Get("sysparm_fields"), "requested_for.email") {
		t.Fatalf("catalog status fields = %s", u.Query().Get("sysparm_fields"))
	}
	tickets, err := ParseStatusPage(strings.NewReader(`{"result":[
		{"sys_id":"a1b2c3","number":"CHG1","approval":"approved","opened_by.user_name":"Dana","opened_by.email":"Dana@Example.test","requested_by.user_name":"dana","requested_by.email":"dana@example.test"},
		{"sys_id":"d4e5f6","number":"CHG2","approval":"requested","opened_by.email":"lee@example.test","requested_by.email":"sam@example.test"}]}`), intent)
	if err != nil {
		t.Fatal(err)
	}
	if len(tickets[0].Requesters) != 1 || tickets[0].Requesters[0] != (TicketPerson{UserName: "dana", Email: "dana@example.test"}) || len(tickets[1].Requesters) != 2 {
		t.Fatalf("requesters = %+v", tickets)
	}
	refs := ApprovedRefs(tickets)
	if len(refs) != 1 || refs[0] != "a1b2c3" {
		t.Fatalf("approved refs = %v", refs)
	}
	endpoint, err = ApproverEndpoint(intent, refs)
	if err != nil {
		t.Fatal(err)
	}
	u, _ = url.Parse(endpoint)
	q := u.Query()
	if u.Path != "/api/now/table/sysapproval_approver" || q.Get("sysparm_query") != "sysapprovalINa1b2c3^state=approved" ||
		q.Get("sysparm_fields") != "sysapproval,approver.user_name,approver.email" || q.Get("sysparm_limit") != "20" {
		t.Fatalf("approver endpoint = %s", endpoint)
	}
	for name, refs := range map[string][]string{"no ticket": nil, "a ticket not asked for": {"zzz"}} {
		if _, err := ApproverEndpoint(intent, refs); err == nil {
			t.Fatalf("an approver read of %s was accepted", name)
		}
	}
	got, err := ParseApproverPage(strings.NewReader(`{"result":[
		{"sysapproval":"a1b2c3","approver.user_name":"dana","approver.email":"dana.alias@example.test"},
		{"sysapproval":"a1b2c3","approver.user_name":"Cab.Manager","approver.email":"cab.manager@example.test"},
		{"sysapproval":"a1b2c3","approver.user_name":"Cab.Manager","approver.email":"cab.manager@example.test"}]}`), intent, tickets)
	if err != nil {
		t.Fatal(err)
	}
	if len(got[0].Approvers) != 2 || len(got[1].Approvers) != 0 {
		t.Fatalf("approvers = %+v", got)
	}
	// The requester approved under another mail address but the same user name:
	// that is still the requester, so only the change manager is independent.
	independent := got[0].IndependentApprovers()
	if len(independent) != 1 || independent[0][0] != "cab.manager@example.test" {
		t.Fatalf("independent approvers = %v", independent)
	}
	if err := ValidateStatusReport(intent, StatusReport{Schedule: "changes", StatusID: intent.StatusID, ObservedAt: time.Now(), Tickets: got}); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"a ticket that was not approved": `{"result":[{"sysapproval":"d4e5f6","approver.email":"x@example.test"}]}`,
		"a ticket not asked for":         `{"result":[{"sysapproval":"zzz","approver.email":"x@example.test"}]}`,
		"a name with a space":            `{"result":[{"sysapproval":"a1b2c3","approver.email":"x y@example.test"}]}`,
	} {
		if _, err := ParseApproverPage(strings.NewReader(body), intent, tickets); err == nil {
			t.Fatalf("an approver page with %s was accepted", name)
		}
	}
	// A report cannot claim approvers for a ticket that is not approved, or
	// more people than the bound.
	forged := append([]TicketStatus(nil), got...)
	forged[1].Approvers = []TicketPerson{{Email: "x@example.test"}}
	if err := ValidateStatusReport(intent, StatusReport{Schedule: "changes", StatusID: intent.StatusID, ObservedAt: time.Now(), Tickets: forged}); err == nil {
		t.Fatal("approvers on a ticket that is not approved were accepted")
	}
}
