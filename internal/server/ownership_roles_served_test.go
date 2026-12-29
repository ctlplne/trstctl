// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// importOneCertificate brings one observed certificate into the inventory and returns its ID.
func importOneCertificate(t *testing.T, h *servedHarness, token, name, fingerprint string) string {
	t.Helper()
	input := map[string]any{"name": name + " inventory", "export": "fingerprint_sha256,common_name\n" + fingerprint + "," + name + "\n"}
	const base = "/api/v1/switching/imports"
	code, body := doBearer(t, h.ts, http.MethodPost, base+"/preview", token, "", input)
	var preview struct{ Digest string }
	if code != http.StatusOK || json.Unmarshal(body, &preview) != nil || preview.Digest == "" {
		t.Fatalf("estate preview HTTP %d: %s", code, body)
	}
	input["preview_digest"] = preview.Digest
	if code, body = doBearer(t, h.ts, http.MethodPost, base, token, "import-"+name, input); code != http.StatusCreated {
		t.Fatalf("estate import HTTP %d: %s", code, body)
	}
	applySwitchingImportsPass(t, h, t.Context())
	cert, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, fingerprint)
	if err != nil {
		t.Fatalf("imported certificate: %v", err)
	}
	return cert.ID
}

type roleView struct {
	State  string `json:"state"`
	Assets int    `json:"assets"`
	Mail   string `json:"mail"`
	People []struct {
		Role          string   `json:"role"`
		Name          string   `json:"name"`
		State         string   `json:"state"`
		Reason        string   `json:"reason"`
		Problem       string   `json:"problem"`
		Repair        string   `json:"repair"`
		MissingRights []string `json:"missing_rights"`
	} `json:"people"`
}

func readRoleView(t *testing.T, h *servedHarness, token, owner string) roleView {
	t.Helper()
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+owner+"/responsibility", token, "", nil)
	var v roleView
	if code != http.StatusOK || json.Unmarshal(body, &v) != nil {
		t.Fatalf("responsibility HTTP %d: %s", code, body)
	}
	return v
}

func (v roleView) person(t *testing.T, name string) (state, problem string) {
	t.Helper()
	for _, p := range v.People {
		if p.Name == name {
			return p.State, p.Problem
		}
	}
	t.Fatalf("no person %q in %+v", name, v.People)
	return "", ""
}

// acceptanceInLists reads what the owner's own record and the owner list say, which come from the
// read model and not from the live record.
func acceptanceInLists(t *testing.T, h *servedHarness, token, owner string) string {
	t.Helper()
	var one struct {
		Acceptance string `json:"acceptance"`
	}
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/owners/"+owner, token, "", nil)
	if code != http.StatusOK || json.Unmarshal(body, &one) != nil {
		t.Fatalf("owner HTTP %d: %s", code, body)
	}
	var list struct {
		Items []struct {
			ID         string `json:"id"`
			Acceptance string `json:"acceptance"`
		} `json:"items"`
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/owners?limit=100", token, "", nil)
	if code != http.StatusOK || json.Unmarshal(body, &list) != nil {
		t.Fatalf("owners HTTP %d: %s", code, body)
	}
	for _, item := range list.Items {
		if item.ID == owner && item.Acceptance != one.Acceptance {
			t.Fatalf("the list says %q and the record says %q", item.Acceptance, one.Acceptance)
		}
	}
	return one.Acceptance
}

// A person named in an owner record that answers for something is asked once, only the person
// named can answer, a decline changes no assignment, and a rebuild gives the same answers.
func TestServedStandingAcceptanceOfAnOwnerRecord(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	for _, m := range []store.TenantMember{
		{Subject: "ana", DisplayName: "Ana", Email: "ana@lab.example", Roles: []string{"admin"}, Source: "test"},
		{Subject: "ben", DisplayName: "Ben", Email: "ben@lab.example", Roles: []string{"admin"}, Source: "test"},
		{Subject: "viv", DisplayName: "Viv", Email: "viv@lab.example", Roles: []string{"viewer"}, Source: "test"},
		{Subject: "boss", DisplayName: "Boss", Email: "boss@lab.example", Roles: []string{"admin"}, Source: "test"},
	} {
		if _, err := h.srv.orch.UpsertTenantMember(ctx, h.tenant, m); err != nil {
			t.Fatalf("seed member %s: %v", m.Subject, err)
		}
	}
	answer := []string{"notifications:read", "notifications:write"}
	boss := seedScopedTokenSubject(t, h.store, h.tenant, "boss", append([]string{"owners:read", "owners:write", "certs:read", "certs:write"}, answer...)...)
	ana := seedScopedTokenSubject(t, h.store, h.tenant, "ana", answer...)
	ben := seedScopedTokenSubject(t, h.store, h.tenant, "ben", answer...)

	// A record that answers for nothing asks nobody, so an upgraded installation stays quiet.
	quiet := servedCreateID(t, h, boss, "quiet", "/api/v1/owners", map[string]any{"kind": "user", "name": "Quiet", "email": "ana@lab.example"})
	if v := readRoleView(t, h, boss, quiet); v.State != "not_asked" {
		t.Fatalf("an owner record that answers for nothing asked somebody: %+v", v)
	}

	chain := []string{"ben@lab.example", "viv@lab.example", "ghost@lab.example"}
	owner := servedCreateID(t, h, boss, "booking", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Booking", "email": "ana@lab.example", "escalation_chain": chain})
	cert := importOneCertificate(t, h, boss, "booking.trial.test", strings.Repeat("d4", 32))
	assign := map[string]any{"owner_id": owner, "reason": "Booking runs it.", "inventory_ids": []string{"certificate/" + cert}}
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ownership/assignments", boss, "assign-booking", assign); code != http.StatusOK {
		t.Fatalf("assignment HTTP %d: %s", code, body)
	}

	view := readRoleView(t, h, boss, owner)
	if view.Mail != "console_only" || view.Assets != 1 || view.State != "not_answered" {
		t.Fatalf("unexpected record standing: %+v", view)
	}
	if state, _ := view.person(t, "ana@lab.example"); state != "not_answered" {
		t.Fatalf("the responsible person was not asked: %s", state)
	}
	if state, problem := view.person(t, "ghost@lab.example"); state != "nobody_to_ask" || problem != "no_account" {
		t.Fatalf("a name with no account: %s %s", state, problem)
	}
	if state, problem := view.person(t, "viv@lab.example"); state != "nobody_to_ask" || problem != "cannot_answer" {
		t.Fatalf("a member without the right: %s %s", state, problem)
	}
	for _, p := range view.People {
		if p.Name == "viv@lab.example" && (len(p.MissingRights) == 0 || p.Repair != "grant_rights") {
			t.Fatalf("the missing right and its repair are not named: %+v", p)
		}
	}

	// The person asked sees the request, an administrator who is not named cannot answer.
	code, body := doBearer(t, h.ts, http.MethodGet, "/api/v1/ownership/responsibility/requests", ana, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), owner) || !strings.Contains(string(body), "Ben") {
		t.Fatalf("the person asked does not see the request with the deputy: %d %s", code, body)
	}
	if code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners/"+owner+"/responsibility/answer",
		seedScopedTokenSubject(t, h.store, h.tenant, "boss", answer...), "boss-answers", map[string]any{"answer": "accepted"}); code != http.StatusForbidden {
		t.Fatalf("an administrator answered for somebody else: HTTP %d", code)
	}

	if code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners/"+owner+"/responsibility/answer", ben, "ben-accepts", map[string]any{"answer": "accepted"}); code != http.StatusOK {
		t.Fatalf("deputy accepts HTTP %d: %s", code, body)
	}
	if code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners/"+owner+"/responsibility/answer", ana, "ana-no-reason", map[string]any{"answer": "declined"}); code != http.StatusBadRequest {
		t.Fatalf("a decline without a reason: HTTP %d", code)
	}
	if code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners/"+owner+"/responsibility/answer", ana, "ana-declines",
		map[string]any{"answer": "declined", "reason": "I do not run booking."}); code != http.StatusOK {
		t.Fatalf("decline HTTP %d: %s", code, body)
	}
	view = readRoleView(t, h, boss, owner)
	if view.State != "declined" || acceptanceInLists(t, h, boss, owner) != "declined" {
		t.Fatalf("the record does not show the decline: %+v", view)
	}
	if state, _ := view.person(t, "ben@lab.example"); state != "accepted" {
		t.Fatalf("the deputy's answer was lost: %s", state)
	}
	stored, err := h.store.GetCertificate(ctx, h.tenant, cert)
	if err != nil || stored.OwnerID == nil || *stored.OwnerID != owner {
		t.Fatalf("a decline changed the assignment: %v", err)
	}

	// Naming the deputy as the owner asks them again, for the new role.
	update := map[string]any{"kind": "user", "name": "Booking", "email": "ben@lab.example", "escalation_chain": chain}
	if code, body = doBearer(t, h.ts, http.MethodPut, "/api/v1/owners/"+owner, boss, "ben-owner", update); code != http.StatusOK {
		t.Fatalf("update HTTP %d: %s", code, body)
	}
	view = readRoleView(t, h, boss, owner)
	if view.State != "not_answered" {
		t.Fatalf("the deputy who became the owner was not asked again: %+v", view)
	}
	if got := acceptanceInLists(t, h, boss, owner); got != "not_answered" {
		t.Fatalf("the lists say %q; the answer of the person who was replaced must not speak for the new one", got)
	}

	// The read model is the events: a rebuild gives the same answers.
	before := readRoleView(t, h, boss, owner)
	if err := h.srv.proj.Rebuild(ctx, h.log); err != nil {
		t.Fatal(err)
	}
	after := readRoleView(t, h, boss, owner)
	beforeJSON, _ := json.Marshal(before)
	afterJSON, _ := json.Marshal(after)
	if string(beforeJSON) != string(afterJSON) {
		t.Fatalf("a rebuild changed the answers:\n%s\n%s", beforeJSON, afterJSON)
	}

	// A person who leaves counts as not accepted, and the administrator sees it.
	if code, _ = doBearer(t, h.ts, http.MethodPost, "/api/v1/owners/"+owner+"/responsibility/answer", ben, "ben-owner-accepts", map[string]any{"role": "owner", "answer": "accepted"}); code != http.StatusOK {
		t.Fatalf("owner accepts HTTP %d", code)
	}
	if v := readRoleView(t, h, boss, owner); v.State != "accepted" || acceptanceInLists(t, h, boss, owner) != "accepted" {
		t.Fatalf("accepted answer not shown: %+v", v)
	}
	if _, _, err := h.srv.orch.OffboardTenantMember(ctx, h.tenant, "ben", "left"); err != nil {
		t.Fatal(err)
	}
	if v := readRoleView(t, h, boss, owner); v.State != "offboarded" || acceptanceInLists(t, h, boss, owner) != "offboarded" {
		t.Fatalf("a person who left still counts: %+v", v)
	}
	code, body = doBearer(t, h.ts, http.MethodGet, "/api/v1/owners?acceptance=not_accepted", boss, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), owner) {
		t.Fatalf("the list filter lost the record: %d %s", code, body)
	}

	// The administrator asks everybody who has not answered, once for each person.
	code, body = doBearer(t, h.ts, http.MethodPost, "/api/v1/ownership/responsibility/ask", boss, "ask-everybody", map[string]any{})
	var asked struct {
		Asked  int `json:"asked"`
		Owners int `json:"owners"`
	}
	if code != http.StatusOK || json.Unmarshal(body, &asked) != nil || asked.Owners < 2 {
		t.Fatalf("ask everybody HTTP %d: %s", code, body)
	}
	if asked.Asked == 0 {
		t.Fatalf("the people who never answered were not asked again: %s", body)
	}
}

// The people of an owner record are asked when the first site is set up under it, and a site with
// its certificate is one thing that the record answers for.
func TestServedPeopleOfAnOwnerRecordAreAskedAtTheFirstSite(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant,
		store.TenantMember{Subject: "ana", DisplayName: "Ana", Email: "ana@lab.example", Roles: []string{"admin"}, Source: "test"}); err != nil {
		t.Fatal(err)
	}
	boss := seedScopedTokenSubject(t, h.store, h.tenant, "boss", "owners:read", "owners:write", "identities:read", "identities:write")
	owner := servedCreateID(t, h, boss, "shop-owner", "/api/v1/owners", map[string]any{"kind": "user", "name": "Shop", "email": "ana@lab.example"})
	if v := readRoleView(t, h, boss, owner); v.State != "not_asked" || v.Assets != 0 {
		t.Fatalf("record without a site = %+v; want nobody asked", v)
	}
	identity := map[string]any{"kind": "x509_certificate", "name": "shop.example.test", "owner_id": owner}
	servedCreateID(t, h, boss, "shop-site", "/api/v1/identities", identity)
	if v := readRoleView(t, h, boss, owner); v.State != "not_answered" || v.Assets != 1 {
		t.Fatalf("record after the first site = %+v; want the person asked about one site", v)
	}
	if _, err := h.srv.orch.RecordCertificate(t.Context(), h.tenant, store.Certificate{
		OwnerID: &owner, Subject: "CN=shop.example.test", Fingerprint: strings.Repeat("e5", 32), Serial: "0e", Source: "issued",
	}); err != nil {
		t.Fatal(err)
	}
	if v := readRoleView(t, h, boss, owner); v.Assets != 1 {
		t.Fatalf("a site and its certificate count as %d", v.Assets)
	}
	// A reminder repeats the request of a person who was asked, and asks nobody for the first time.
	if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant,
		store.TenantMember{Subject: "ben", DisplayName: "Ben", Email: "ben@lab.example", Roles: []string{"admin"}, Source: "test"}); err != nil {
		t.Fatal(err)
	}
	if n, err := h.srv.runOwnerRoleRemindersOnce(t.Context(), time.Now().Add(4*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("reminders = %d, %v; want one", n, err)
	}
	if n, err := h.srv.runOwnerRoleRemindersOnce(t.Context(), time.Now().Add(8*24*time.Hour)); err != nil || n != 0 {
		t.Fatalf("second reminders = %d, %v; want none", n, err)
	}
}

// The mail that names a person responsible left, and its receipt was refused afterwards: the
// message counted as failed and went out ten times.
func TestServedPersonNamedInAnOwnerRecordGetsOneMail(t *testing.T) {
	relay := startP15SMTPRelay(t)
	channels, err := notificationChannelsFromConfig(config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr,
		From: "alerts@lab.example", To: []string{"team@lab.example"}, NamedRecipients: true, NamedRecipientDomains: []string{"lab.example"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = channels })
	h.srv.notifications.SetPublicOrigin("https://trstctl.example.test")
	for _, m := range []store.TenantMember{
		{Subject: "ana", DisplayName: "Ana", Email: "ana@lab.example", Roles: []string{"admin"}, Source: "test"},
		{Subject: "ben", DisplayName: "Ben", Email: "ben@lab.example", Roles: []string{"admin"}, Source: "test"},
		{Subject: "boss", DisplayName: "Boss", Email: "boss@lab.example", Roles: []string{"admin"}, Source: "test"},
	} {
		if _, err := h.srv.orch.UpsertTenantMember(t.Context(), h.tenant, m); err != nil {
			t.Fatal(err)
		}
	}
	boss := seedScopedTokenSubject(t, h.store, h.tenant, "boss", "owners:read", "owners:write", "certs:read", "certs:write", "notifications:read")
	owner := servedCreateID(t, h, boss, "booking", "/api/v1/owners", map[string]any{
		"kind": "user", "name": "Booking", "email": "ana@lab.example", "escalation_chain": []string{"ben@lab.example"}})
	cert := importOneCertificate(t, h, boss, "booking.trial.test", strings.Repeat("d5", 32))
	if code, body := doBearer(t, h.ts, http.MethodPost, "/api/v1/ownership/assignments", boss, "assign",
		map[string]any{"owner_id": owner, "reason": "Booking runs it.", "inventory_ids": []string{"certificate/" + cert}}); code != http.StatusOK {
		t.Fatalf("assignment HTTP %d: %s", code, body)
	}
	for range 3 {
		if err := h.srv.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.SystemPool().Exec(t.Context(), `UPDATE outbox SET next_attempt_at = now() WHERE tenant_id = $1 AND status = 'pending'`, h.tenant); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]int{}
	for len(relay.mails) > 0 {
		sent := <-relay.mails
		msg, err := mail.ReadMessage(strings.NewReader(sent))
		if err != nil {
			t.Fatal(err)
		}
		got[msg.Header.Get("To")]++
		if msg.Header.Get("Subject") != "Responsibility: Boss named you responsible for booking.trial.test" || !strings.Contains(sent, "https://trstctl.example.test/notifications") {
			t.Errorf("the mail does not say what it is about:\n%s", sent)
		}
	}
	if len(got) != 2 || got["ana@lab.example"] != 1 || got["ben@lab.example"] != 1 {
		t.Errorf("mails by recipient = %v, want one to each person", got)
	}
	var open int
	if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2 AND status <> 'delivered'`,
		h.tenant, notify.DestinationOwnership).Scan(&open); err != nil || open != 0 {
		t.Errorf("%d requests count as not delivered, %v", open, err)
	}
}
