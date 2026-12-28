// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/ticketintake"
)

// A queued alert holds IDs. What leaves the server calls the identity by name and puts the
// person's name behind their ID for the organization's own channels, keeps the person's ID for a paging service,
// and leads to the page.
func TestServedMessagesCallPeopleAndThingsByName(t *testing.T) {
	chat, pager := &srAlarmChannel{name: "slack"}, &srAlarmChannel{name: "pagerduty"}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.NotificationChannels = []notify.Notifier{chat, pager}
		d.PublicOrigin = "https://console.example.com"
	})
	ctx := t.Context()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "names-admin", "*")
	const subject = "7f3b2a10-9c4d-4e8a-b1f6-0d5e6a7b8c9d"
	for who, roles := range map[string][]string{subject: {"viewer"}, "00u1secretsonly": {"secrets-reader"}} {
		if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/access/members/"+who, admin,
			map[string]any{"display_name": "Ana Lopez", "roles": roles}); status != http.StatusOK {
			t.Fatalf("add member = %d %s", status, body)
		}
	}
	for who, want := range map[string]bool{subject: true, "00u1secretsonly": false, "nobody-0000": false} {
		if sight, err := h.srv.api.ReaderSight(ctx, h.tenant, who); err != nil || sight.People != want {
			t.Errorf("may %s read people = %t %v, want %t", who, sight.People, err, want)
		}
	}
	owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "Payments", "")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: "shop.example.com", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(notify.Alert{Kind: notify.KindResponseIntegration, TenantID: h.tenant, Subject: identity.ID,
		Detail: subject + " asks to revoke " + identity.ID + " of " + owner.ID + "."})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		_, err := h.srv.outbox.EnqueueIfAbsent(ctx, tx, orchestrator.Entry{TenantID: h.tenant,
			Destination: notify.DestinationResponse, IdempotencyKey: "names-proof", Payload: payload})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	own, outside := chat.take(), pager.take()
	if len(own) != 1 || len(outside) != 1 {
		t.Fatalf("sent %d and %d messages", len(own), len(outside))
	}
	const want = "trstctl alert (response.integration): shop.example.com — " + subject + " · Ana Lopez asks to revoke shop.example.com of Payments. — open https://console.example.com/incidents"
	if got := notify.FormatMessage(own[0]); got != want {
		t.Errorf("own channel:\n got %s\nwant %s", got, want)
	}
	if got := notify.FormatMessage(outside[0]); !strings.Contains(got, subject+" asks to revoke shop.example.com") || strings.Contains(got, "Ana") {
		t.Errorf("paging service: %s", got)
	}

	// A ticket note names who decided as it goes to the relay; the queued note keeps the ID.
	agents := &agentService{store: h.store}
	queued, err := json.Marshal(ticketintake.NoteIntent{Text: "trstctl approved certificate request r1 for shop.example.com (by " + subject + ")."})
	if err != nil {
		t.Fatal(err)
	}
	sent, err := agents.projectClaimedJobPayloadContext(ctx, store.AgentJob{TenantID: h.tenant, Destination: ticketintake.NoteJobKind, Payload: queued})
	if err != nil || !strings.Contains(string(sent), "(by "+subject+" · Ana Lopez).") || !strings.Contains(string(queued), "(by "+subject+").") {
		t.Errorf("note to the relay = %s %v", sent, err)
	}
}
