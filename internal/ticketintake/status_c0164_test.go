// SPDX-License-Identifier: BUSL-1.1

package ticketintake

import (
	"net/url"
	"strings"
	"testing"
)

func TestC0164StatusReadCarriesMappedSubjectAndProfile(t *testing.T) {
	intent := statusIntent()
	intent.SubjectField, intent.ProfileField = "u_subject", "u_profile"
	endpoint, err := StatusEndpoint(intent)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(endpoint)
	if got := u.Query().Get("sysparm_fields"); got != "sys_id,number,approval,state,opened_by.user_name,opened_by.email,requested_by.user_name,requested_by.email,u_subject,u_profile" {
		t.Fatalf("sysparm_fields = %q", got)
	}
	got, err := ParseStatusPage(strings.NewReader(`{"result":[
		{"sys_id":{"display_value":"a1b2c3","value":"a1b2c3"},"number":{"display_value":"CHG1","value":"CHG1"},
		 "approval":{"display_value":"Approved","value":"approved"},"state":{"display_value":"Open","value":"-1"},
		 "u_subject":{"display_value":"edited.example","value":"edited.example"},"u_profile":"web"}]}`), intent)
	if err != nil || len(got) != 1 {
		t.Fatalf("parsed = %+v %v", got, err)
	}
	if got[0].Approval != ApprovalApproved || got[0].Subject != "edited.example" || got[0].Profile != "web" {
		t.Fatalf("status = %+v", got[0])
	}
	if got[0].MatchesIntake("original.example", "web") {
		t.Fatal("an edited subject still matches the intake snapshot")
	}
	if !got[0].MatchesIntake("edited.example", "web") {
		t.Fatal("unchanged content does not match")
	}
	if (TicketStatus{Approval: ApprovalApproved}).MatchesIntake("a", "b") {
		t.Fatal("a status with no content matched")
	}
	intent.ProfileField = ""
	if _, err := StatusEndpoint(intent); err == nil {
		t.Fatal("half-mapped fields accepted")
	}
}

func TestN0283ServiceNowRequesterResolvesToMailbox(t *testing.T) {
	intent := SyncIntent{System: SystemServiceNow, InstanceURL: "https://corp.service-now.example", SNTable: "sc_req_item",
		SubjectField: "u_subject", ProfileField: "u_profile", RequesterField: "opened_by", PageLimit: 10}
	endpoint, err := Endpoint(intent)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(endpoint)
	if !strings.Contains(u.Query().Get("sysparm_fields"), "opened_by.email") {
		t.Fatalf("fields = %q", u.Query().Get("sysparm_fields"))
	}
	page, err := ParsePage(strings.NewReader(`{"result":[{"sys_id":{"value":"a1","display_value":"a1"},
		"u_subject":"x.example","u_profile":"web","opened_by":{"display_value":"Smith, John","value":"u1"},
		"opened_by.email":{"display_value":"John.Smith@Example.com","value":"John.Smith@Example.com"}}]}`), intent)
	if err != nil || len(page.Tickets) != 1 {
		t.Fatalf("page = %+v %v", page, err)
	}
	if tk := page.Tickets[0]; tk.Requester != "john.smith@example.com" || tk.RequesterEmail != tk.Requester {
		t.Fatalf("ticket = %+v", tk)
	}
	page, err = ParsePage(strings.NewReader(`{"result":[{"sys_id":"a2","u_subject":"x","u_profile":"web",
		"opened_by":{"display_value":"Smith, John","value":"u1"}}]}`), intent)
	if err != nil || page.Tickets[0].RequesterEmail != "" {
		t.Fatalf("unresolved requester reported as resolved: %+v %v", page, err)
	}
}
