// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/ticket"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/outboxgc"
	"trstctl.com/trstctl/internal/store"
)

// ticketStandIn answers like ServiceNow's Table API and Jira Cloud's REST API. A query
// joins its conditions with "^OR" as ServiceNow does. faults are applied, in order, to
// the creates: "401", "429", or "lost" (the ticket is made and the answer never comes).
type ticketStandIn struct {
	mu      sync.Mutex
	records []map[string]string
	faults  []string
	notes   map[string][]string
}

func (s *ticketStandIn) add(record map[string]string) map[string]string {
	if record["sys_id"] == "" {
		record["sys_id"] = "rec" + strconv.Itoa(len(s.records)+1)
	}
	if record["state"] == "" {
		record["state"] = "1"
	}
	if record["sys_created_on"] == "" {
		record["sys_created_on"] = time.Now().UTC().Format(time.DateTime)
	}
	record["number"] = "INC00" + strconv.Itoa(len(s.records)+1)
	s.records = append(s.records, record)
	return record
}

func (s *ticketStandIn) find(id string) map[string]string {
	for _, record := range s.records {
		if record["sys_id"] == id {
			return record
		}
	}
	return nil
}

func (s *ticketStandIn) snapshot() []map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]map[string]string, 0, len(s.records))
	for _, record := range s.records {
		copied := map[string]string{}
		for k, v := range record {
			copied[k] = v
		}
		out = append(out, copied)
	}
	return out
}

func (s *ticketStandIn) noteCount(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.notes[id])
}

// create applies the next fault. It reports whether the handler may answer.
func (s *ticketStandIn) create(w http.ResponseWriter, r *http.Request, record map[string]string) (map[string]string, bool) {
	fault := ""
	s.mu.Lock()
	if len(s.faults) > 0 {
		fault, s.faults = s.faults[0], s.faults[1:]
	}
	var made map[string]string
	if fault == "" || fault == "lost" {
		made = s.add(record)
	}
	s.mu.Unlock()
	switch fault {
	case "401":
		w.WriteHeader(http.StatusUnauthorized)
	case "429":
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
	case "lost":
		// Wait until the caller gives up, as a timeout would.
		select {
		case <-r.Context().Done():
		case <-time.After(8 * time.Second):
		}
		panic(http.ErrAbortHandler)
	default:
		return made, true
	}
	return nil, false
}

var jqlLabel = regexp.MustCompile(`^labels = "([A-Za-z0-9-]+)"$`)

func (s *ticketStandIn) jiraIssue(record map[string]string) map[string]any {
	name, category := "To Do", "new"
	if record["state"] == serviceNowResolved {
		name, category = "Done", "done"
	}
	return map[string]any{"id": record["sys_id"], "key": "SEC-" + strings.TrimPrefix(record["sys_id"], "rec"),
		"fields": map[string]any{"status": map[string]any{"name": name, "statusCategory": map[string]string{"key": category}}}}
}

func (s *ticketStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	answer := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	text := func(key string) string { v, _ := body[key].(string); return v }
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && path == "/api/now/table/incident":
		record := map[string]string{}
		for key := range body {
			record[key] = text(key)
		}
		delete(record, "sys_id")
		if made, ok := s.create(w, r, record); ok {
			w.WriteHeader(http.StatusCreated)
			answer(map[string]any{"result": made})
		}
		return
	case r.Method == http.MethodPost && path == "/rest/api/3/issue":
		fields, _ := body["fields"].(map[string]any)
		labels, _ := fields["labels"].([]any)
		record := map[string]string{"summary": fields["summary"].(string)}
		if len(labels) == 1 {
			record["label"], _ = labels[0].(string)
		}
		if made, ok := s.create(w, r, record); ok {
			w.WriteHeader(http.StatusCreated)
			issue := s.jiraIssue(made)
			delete(issue, "fields")
			answer(issue)
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && path == "/api/now/table/incident":
		rows := []map[string]string{}
		for _, record := range s.records {
			if slices.ContainsFunc(strings.Split(r.URL.Query().Get("sysparm_query"), "^OR"), func(condition string) bool {
				field, value, _ := strings.Cut(condition, "=")
				return record[field] == value
			}) {
				rows = append(rows, record)
			}
		}
		answer(map[string]any{"result": rows})
	case strings.HasPrefix(path, "/api/now/table/incident/"):
		record := s.find(strings.TrimPrefix(path, "/api/now/table/incident/"))
		if record == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPatch {
			if note := text("work_notes"); note != "" {
				s.note(record["sys_id"], note)
			}
			for _, key := range []string{"state", "close_notes"} {
				if v := text(key); v != "" {
					record[key] = v
				}
			}
		}
		out := map[string]string{"work_notes": strings.Join(s.notes[record["sys_id"]], "\n")}
		for k, v := range record {
			out[k] = v
		}
		answer(map[string]any{"result": out})
	case r.Method == http.MethodGet && path == "/rest/api/3/search/jql":
		issues := []any{}
		if m := jqlLabel.FindStringSubmatch(r.URL.Query().Get("jql")); m != nil {
			for _, record := range s.records {
				if record["label"] == m[1] {
					issues = append(issues, s.jiraIssue(record))
				}
			}
		}
		answer(map[string]any{"issues": issues})
	case strings.HasPrefix(path, "/rest/api/3/issue/"):
		id, rest, _ := strings.Cut(strings.TrimPrefix(path, "/rest/api/3/issue/"), "/")
		record := s.find(id)
		if record == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch {
		case rest == "" && r.Method == http.MethodGet:
			answer(s.jiraIssue(record))
		case rest == "comment" && r.Method == http.MethodGet:
			comments := []any{}
			for _, note := range s.notes[id] {
				comments = append(comments, map[string]any{"body": note})
			}
			answer(map[string]any{"comments": comments})
		case rest == "comment" && r.Method == http.MethodPost:
			s.note(id, string(raw))
			w.WriteHeader(http.StatusCreated)
			answer(map[string]any{})
		case rest == "transitions" && r.Method == http.MethodGet:
			answer(map[string]any{"transitions": []any{
				map[string]any{"id": "11", "name": "Start work", "to": map[string]any{"name": "In Progress", "statusCategory": map[string]string{"key": "indeterminate"}}},
				map[string]any{"id": "31", "name": "Resolve", "to": map[string]any{"name": "Done", "statusCategory": map[string]string{"key": "done"}}},
				map[string]any{"id": "41", "name": "Won't do", "to": map[string]any{"name": "Rejected", "statusCategory": map[string]string{"key": "done"}}},
			}})
		case rest == "transitions" && r.Method == http.MethodPost:
			chosen, _ := body["transition"].(map[string]any)
			record["state"], record["transition"] = serviceNowResolved, chosen["id"].(string)
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (s *ticketStandIn) note(id, text string) {
	if s.notes == nil {
		s.notes = map[string][]string{}
	}
	s.notes[id] = append(s.notes[id], text)
}

// deliverTickets runs the queue until nothing is due, retrying at once, as a restarted
// worker would. A rate-limited row becomes due again after the receiver's second.
func deliverTickets(t *testing.T, h *servedHarness, rounds int) {
	t.Helper()
	for range rounds {
		worker := orchestrator.NewOutbox(h.store, orchestrator.WithBackoff(func(int) time.Duration { return 500 * time.Millisecond }),
			orchestrator.WithCircuitBreaker(1000, time.Millisecond))
		for {
			n, err := worker.Dispatch(t.Context(), h.srv.obHandler)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				break
			}
		}
		time.Sleep(1100 * time.Millisecond)
	}
}

func listTickets(t *testing.T, h *servedHarness, token, query string) []map[string]any {
	t.Helper()
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/itsm/tickets"+query, token, nil)
	if status != http.StatusOK {
		t.Fatalf("list tickets: %d %s", status, body)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	return out.Items
}

func closeTicketByID(t *testing.T, h *servedHarness, token, id, key string, body map[string]any) int {
	t.Helper()
	status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/itsm/tickets/"+id+"/close", token, key, body)
	return status
}

func serviceNowTicketHarness(t *testing.T, stand *ticketStandIn) (*servedHarness, string, map[string]any) {
	t.Helper()
	instance := httptest.NewServer(stand)
	t.Cleanup(instance.Close)
	t.Setenv("TRSTCTL_SERVICENOW_TOKEN", "servicenow-test-token")
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ServiceNowBindings = []api.ServiceNowBinding{{TenantID: servedTestTenant, InstanceURL: instance.URL, TokenRef: "env:TRSTCTL_SERVICENOW_TOKEN", // #nosec G101 -- an env: reference to a test-only value (CWE-798)
			AllowPrivateEndpoint: true, PrivateEgressCIDRs: []string{serviceNowSinkCIDR(t, instance.URL)}}}
	})
	token := seedScopedToken(t, h.store, h.tenant, "incidents:write", "incidents:read", string(authz.PrivateEgress))
	open := map[string]any{"instance_url": instance.URL, "table": "incident", "token_ref": "env:TRSTCTL_SERVICENOW_TOKEN", // #nosec G101 -- an env: reference to a test-only value (CWE-798)
		"short_description": "Certificate ends soon", "allow_private_endpoint": true}
	return h, token, open
}

func openServiceNowTicket(t *testing.T, h *servedHarness, token, key string, open map[string]any, correlation string) (int, string) {
	t.Helper()
	body := map[string]any{"correlation_id": correlation}
	for k, v := range open {
		body[k] = v
	}
	status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/itsm/servicenow/tickets", token, key, body)
	var opened struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(raw, &opened)
	return status, opened.ID
}

// A close reaches the one record that the system returned when the ticket was opened:
// neither a correlation ID that would join conditions nor one that other records carry
// reaches anybody else's ticket.
func TestServedTicketCloseReachesOnlyTheRecordItOpened(t *testing.T) {
	stand := &ticketStandIn{}
	for _, foreign := range []map[string]string{
		{"sys_id": "hr1", "active": "true", "correlation_id": "", "short_description": "payroll is down"},
		{"sys_id": "other-org", "active": "true", "correlation_id": "shared-1", "short_description": "another organization"},
	} {
		stand.add(foreign)
	}
	h, token, open := serviceNowTicketHarness(t, stand)

	for _, bad := range []string{"mine^ORactive=true", "mine\nactive=true", strings.Repeat("x", 101)} {
		if status, _ := openServiceNowTicket(t, h, token, "bad-"+strconv.Itoa(len(bad)), open, bad); status != http.StatusBadRequest {
			t.Fatalf("opening with correlation %q = %d, want 400", bad, status)
		}
	}
	_, first := openServiceNowTicket(t, h, token, "open-1", open, "shared-1")
	_, second := openServiceNowTicket(t, h, token, "open-2", open, "shared-1")
	deliverTickets(t, h, 1)
	if status := closeTicketByID(t, h, token, first, "close-1", map[string]any{"reason": "replaced"}); status != http.StatusAccepted {
		t.Fatalf("close = %d", status)
	}
	deliverTickets(t, h, 1)

	closed := 0
	for _, record := range stand.snapshot() {
		if record["state"] == serviceNowResolved {
			closed++
			if record["sys_id"] != "rec3" {
				t.Fatalf("closing one ticket changed %s (%s)", record["sys_id"], record["short_description"])
			}
		}
	}
	if closed != 1 {
		t.Fatalf("closed %d records, want the one of ticket %s and not of %s: %+v", closed, first, second, stand.snapshot())
	}
	tickets := listTickets(t, h, token, "")
	if len(tickets) != 2 {
		t.Fatalf("tickets = %+v", tickets)
	}
	for _, row := range tickets {
		want := "open"
		if row["id"] == first {
			want = "closed"
		}
		if row["status"] != want || row["number"] == nil {
			t.Fatalf("ticket = %+v, want status %s with a number", row, want)
		}
	}
}

// A ticket from before trstctl kept record IDs is closed only when exactly one record
// with its correlation ID was created when it was asked for.
func TestServedUnrecordedServiceNowTicketClosesOnlyASingleMatch(t *testing.T) {
	stand := &ticketStandIn{}
	stand.add(map[string]string{"sys_id": "single", "correlation_id": "old-single"})
	stand.add(map[string]string{"sys_id": "twin-a", "correlation_id": "old-twin"})
	stand.add(map[string]string{"sys_id": "twin-b", "correlation_id": "old-twin"})
	stand.add(map[string]string{"sys_id": "long-ago", "correlation_id": "old-early", "sys_created_on": "2020-01-01 00:00:00"})
	h, token, open := serviceNowTicketHarness(t, stand)

	ids := map[string]string{}
	for _, correlation := range []string{"old-single", "old-twin", "old-early"} {
		id := uuid.NewString()
		ids[correlation] = id
		payload, err := json.Marshal(orchestrator.ServiceNowTicketRequest{ID: id, InstanceURL: open["instance_url"].(string), Table: "incident",
			TokenRef: "env:TRSTCTL_SERVICENOW_TOKEN", ShortDescription: "old", CorrelationID: correlation, AllowPrivateEndpoint: true}) // #nosec G101 -- an env: reference to a test-only value (CWE-798)
		if err != nil {
			t.Fatal(err)
		}
		// Only the request is retained, as an earlier version recorded it.
		eventID := uuid.NewSHA1(uuid.NameSpaceOID, []byte("itsm-ticket-request\x00"+h.tenant+"\x00"+id)).String()
		if _, err := h.log.Append(t.Context(), events.Event{ID: eventID, Type: orchestrator.EventITSMTicketRequested, TenantID: h.tenant, Data: payload}); err != nil {
			t.Fatal(err)
		}
		if status := closeTicketByID(t, h, token, id, "close-"+correlation, map[string]any{"reason": "done"}); status != http.StatusAccepted {
			t.Fatalf("close %s = %d", correlation, status)
		}
	}
	deliverTickets(t, h, 1)
	for _, record := range stand.snapshot() {
		if got, want := record["state"] == serviceNowResolved, record["sys_id"] == "single"; got != want {
			t.Fatalf("record %s resolved=%v", record["sys_id"], got)
		}
	}
	for _, row := range listTickets(t, h, token, "") {
		problem, _ := row["problem"].(string)
		if row["id"] == ids["old-single"] {
			if row["status"] != "closed" {
				t.Fatalf("single match = %+v", row)
			}
		} else if row["status"] == "closed" || !strings.Contains(problem, "Close it in the ticket system") {
			t.Fatalf("an unclear match must tell the person to close it there: %+v", row)
		}
	}
}

// However a create fails, one request makes one ServiceNow ticket: a refusal, a rate
// limit, and an answer that never comes after the ticket was made.
func TestServedServiceNowTicketIsOneAcrossFailures(t *testing.T) {
	stand := &ticketStandIn{faults: []string{"401", "429", "lost"}}
	h, token, open := serviceNowTicketHarness(t, stand)
	status, id := openServiceNowTicket(t, h, token, "open", open, "case-1")
	if status != http.StatusAccepted {
		t.Fatalf("open = %d", status)
	}
	deliverTickets(t, h, 5)
	if records := stand.snapshot(); len(records) != 1 {
		t.Fatalf("records = %+v, want one", records)
	}
	tickets := listTickets(t, h, token, "")
	if len(tickets) != 1 || tickets[0]["id"] != id || tickets[0]["status"] != "open" || tickets[0]["number"] != "INC001" {
		t.Fatalf("ticket = %+v", tickets)
	}

	// A read that finds nothing new records nothing; one that finds a new state records it.
	read := func(at time.Duration) map[string]any {
		t.Helper()
		if err := h.srv.runTicketSweepAt(t.Context(), time.Now().Add(at)); err != nil {
			t.Fatal(err)
		}
		deliverTickets(t, h, 1)
		return listTickets(t, h, token, "")[0]
	}
	before := read(2 * time.Hour)["updated_at"]
	if after := read(4 * time.Hour); after["updated_at"] != before {
		t.Fatalf("an unchanged read recorded a step: %v then %v", before, after["updated_at"])
	}
	stand.mu.Lock()
	stand.records[0]["state"] = "2"
	stand.mu.Unlock()
	if after := read(6 * time.Hour); after["state"] != "2" || after["updated_at"] == before {
		t.Fatalf("a changed state was not recorded: %+v", after)
	}
}

// A Jira issue that trstctl opened is found by its record however old it is: it is
// closed with the named transition, else with the one that ends the issue, and an issue
// that somebody closed already counts as done.
func TestServedJiraTicketClosesByItsRecordedIssue(t *testing.T) {
	shortJiraSearchLag(t)
	stand := &ticketStandIn{faults: []string{"429", "lost"}}
	jira := httptest.NewServer(stand)
	t.Cleanup(jira.Close)
	t.Setenv("TRSTCTL_JIRA_TOKEN", "jira-response-token")
	h := newOperatingServedHarness(t, config.Protocols{},
		bindOutboundEnvCredentialRefs("response_integration", []string{jira.URL}, "env:TRSTCTL_JIRA_TOKEN"))
	token := seedScopedToken(t, h.store, h.tenant, "incidents:write", "incidents:read", string(authz.PrivateEgress))
	destination := func(id string) map[string]any {
		return map[string]any{"id": id, "provider": "jira", "endpoint_url": jira.URL, "project_key": "SEC",
			"token_ref": "env:TRSTCTL_JIRA_TOKEN", "allow_private_endpoint": true, "private_egress_cidrs": []string{serviceNowSinkCIDR(t, jira.URL)}} // #nosec G101 -- an env: reference to a test-only value (CWE-798)
	}
	certificate := uuid.NewString()
	dispatch := func(key, destinationID string) string {
		status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/incidents/response-integrations/dispatch", token, key, map[string]any{
			"title": "Contain the payments key", "certificate_id": certificate, "destinations": []map[string]any{destination(destinationID)}})
		var out struct {
			Destinations []struct {
				TicketID string `json:"ticket_id"`
			} `json:"destinations"`
		}
		if status != http.StatusAccepted || json.Unmarshal(raw, &out) != nil || out.Destinations[0].TicketID == "" {
			t.Fatalf("dispatch = %d %s", status, raw)
		}
		return out.Destinations[0].TicketID
	}
	named := dispatch("jira-a", "a")
	deliverTickets(t, h, 4)
	if records := stand.snapshot(); len(records) != 1 {
		t.Fatalf("issues after a rate limit and a lost answer = %+v, want one", records)
	}
	plain := dispatch("jira-b", "b")
	byHand := dispatch("jira-c", "c")
	deliverTickets(t, h, 1)
	stand.mu.Lock()
	stand.records[2]["state"] = serviceNowResolved // somebody closes it in Jira
	stand.mu.Unlock()
	if _, err := outboxgc.New(h.store, time.Nanosecond).Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, body := range map[string]map[string]any{
		named:  {"reason": "replaced", "transition": "Won't do"},
		plain:  {"reason": "replaced"},
		byHand: {"reason": "replaced"},
	} {
		if status := closeTicketByID(t, h, token, id, "close-"+id, body); status != http.StatusAccepted {
			t.Fatalf("close %s = %d", id, status)
		}
	}
	deliverTickets(t, h, 2)
	records := stand.snapshot()
	if records[0]["transition"] != "41" || records[1]["transition"] != "31" || records[2]["transition"] != "" {
		t.Fatalf("transitions = %+v", records)
	}
	tickets := listTickets(t, h, token, "?certificate_id="+certificate)
	if len(tickets) != 3 {
		t.Fatalf("tickets of the certificate = %+v", tickets)
	}
	for _, row := range tickets {
		if row["status"] != "closed" || row["state"] != "Done" || !strings.HasPrefix(row["number"].(string), "SEC-") {
			t.Fatalf("ticket = %+v", row)
		}
	}
}

// A ticket channel keeps one ticket for one case through refusals, rate limits, lost
// answers, restarts and repeated notices; it adds a note when the case gets worse and
// closes the ticket when the case ends. Its test message opens and closes one ticket.
func TestServedTicketChannelKeepsOneTicketPerCase(t *testing.T) {
	for _, system := range []string{"servicenow", "jira"} {
		t.Run(system, func(t *testing.T) { ticketChannelCase(t, system) })
	}
}

func shortJiraSearchLag(t *testing.T) {
	previous := ticket.JiraSearchLag
	ticket.JiraSearchLag = 500 * time.Millisecond
	t.Cleanup(func() { ticket.JiraSearchLag = previous })
}

// standInClient sends the channel's calls to the stand-in, whatever host they name.
type standInClient struct{ target *url.URL }

func (c standInClient) Do(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.URL.Scheme, clone.URL.Host, clone.Host = c.target.Scheme, c.target.Host, ""
	return http.DefaultClient.Do(clone)
}

func ticketChannelCase(t *testing.T, system string) {
	shortJiraSearchLag(t)
	stand := &ticketStandIn{faults: []string{"401", "429", "lost"}}
	server := httptest.NewServer(stand)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	ctx := t.Context()
	h.srv.notificationTenantChannels.SetHTTPClient(standInClient{target})
	const secretName = "itsm-account" // #nosec G101 -- the name of a test-only secret (CWE-798)
	token := seedScopedToken(t, h.store, h.tenant, "notifications:write", "notifications:read", "incidents:read", "secrets:read", "secrets:write")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", token,
		map[string]any{"name": secretName, "value": "robot@example.test:api-token"}); status != http.StatusCreated {
		t.Fatalf("store the account: %d %s", status, body)
	}
	endpoint := "https://itsm.example.test"
	if system == "jira" {
		endpoint += "/projects/SEC"
	}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels", token, "channel", map[string]any{
		"id": system, "channel_type": system, "endpoint_url": endpoint, "credential_ref": "secret://" + secretName}); status != http.StatusCreated {
		t.Fatalf("create channel: %d %s", status, body)
	}

	recorded, err := h.srv.orch.RecordCertificate(ctx, h.tenant, store.Certificate{Subject: "CN=pay.example.test", Serial: "0a01",
		Fingerprint: strings.Repeat("a", 64), Source: "import", Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	certificate := recorded.ID
	notice := func(key string, days int, severity string) {
		t.Helper()
		payload, err := json.Marshal(notify.Alert{Kind: notify.KindCertificateExpiry, TenantID: h.tenant, CertificateID: certificate,
			Subject: "CN=pay.example.test", ThresholdDays: &days, Severity: severity})
		if err != nil {
			t.Fatal(err)
		}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := h.srv.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: h.tenant,
				Destination: notify.DestinationExpiry, IdempotencyKey: key, Payload: payload})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	notice("expiry:30", 30, notify.AlertSeverityWarning)
	deliverTickets(t, h, 5)
	records := stand.snapshot()
	if len(records) != 1 || records[0]["state"] != "1" {
		t.Fatalf("records after a refusal, a rate limit and a lost answer = %+v, want one open", records)
	}
	id := records[0]["sys_id"]

	// The same notice again, a restart, and another notice that is no worse.
	notice("expiry:30", 30, notify.AlertSeverityWarning)
	notice("expiry:30-again", 30, notify.AlertSeverityWarning)
	deliverTickets(t, h, 1)
	if len(stand.snapshot()) != 1 || stand.noteCount(id) != 0 {
		t.Fatalf("a repeated notice changed the system: %+v, notes %d", stand.snapshot(), stand.noteCount(id))
	}
	notice("expiry:7", 7, notify.AlertSeverityCritical)
	deliverTickets(t, h, 1)
	if len(stand.snapshot()) != 1 || stand.noteCount(id) != 1 {
		t.Fatalf("a worse notice = %+v, notes %d, want one note on the one ticket", stand.snapshot(), stand.noteCount(id))
	}
	tickets := listTickets(t, h, token, "?certificate_id="+certificate)
	if len(tickets) != 1 || tickets[0]["status"] != "open" || tickets[0]["channel"] != system {
		t.Fatalf("tickets = %+v", tickets)
	}

	// The certificate is replaced: the case is over.
	if err := h.srv.runTicketSweepAt(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if stand.snapshot()[0]["state"] != "1" {
		t.Fatal("the ticket of a certificate that is still ending was closed")
	}
	if err := h.srv.orch.SupersedeCertificate(ctx, h.tenant, recorded.Fingerprint, recorded.Serial, "0a02", time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := h.srv.runTicketSweepAt(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		deliverTickets(t, h, 1)
	}
	if records := stand.snapshot(); len(records) != 1 || records[0]["state"] != serviceNowResolved {
		t.Fatalf("after the case ended = %+v", records)
	}

	status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-channels/"+system+"/test", token, "channel-test", map[string]any{})
	if status != http.StatusAccepted {
		t.Fatalf("test message = %d %s", status, body)
	}
	deliverTickets(t, h, 1)
	records = stand.snapshot()
	if len(records) != 2 || records[1]["state"] != serviceNowResolved {
		t.Fatalf("the test message = %+v, want one ticket opened and closed", records)
	}
}
