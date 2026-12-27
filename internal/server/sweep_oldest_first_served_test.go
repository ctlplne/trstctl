// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A hundred validation records could not be removed, and somebody was told of each. Then one more.
func TestServedLeftRecordNoticesReachPastTheHundredth(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	stuck := func(from, to int) {
		t.Helper()
		if _, err := h.store.SystemPool().Exec(t.Context(), `INSERT INTO outbox (tenant_id, destination, payload, idempotency_key, effect_lane, status, last_error, created_at)
			SELECT $1, 'acme.dns01.cleanup', convert_to(json_build_object('config_id', 'c', 'provider', 'rfc2136', 'domain', 'corp.test',
			       'record_name', '_acme-challenge.n' || i || '.corp.test', 'value', 'v')::text, 'UTF8'),
			       'oldest-stuck-' || i, 'oldest:' || i, 'failed', 'refused', now() - interval '25 hours'
			  FROM generate_series($2::int, $3::int) i`, h.tenant, from, to); err != nil {
			t.Fatal(err)
		}
	}
	stuck(1, 100)
	told, err := h.srv.runLeftValidationRecordNoticesAt(t.Context(), time.Now())
	if err != nil || told != 100 {
		t.Fatalf("setup: told of %d records: %v", told, err)
	}
	stuck(101, 101)
	if told, err = h.srv.runLeftValidationRecordNoticesAt(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if told != 1 {
		t.Errorf("nobody is told of the record that got stuck after the first hundred (told %d)", told)
	}
}

// Five hundred certificates of owners whom no mail can reach were revoked for a stolen key, and an
// hour later one whose owner is a person with an address.
func TestServedKeyCompromiseNoticesReachPastThoseNobodyCanBeToldOf(t *testing.T) {
	relay := startSMTPRelayCapture(t, make(chan smtpCapture, 64))
	channels, err := notificationChannelsFromConfig(config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr,
		From: "alerts@clock.example", To: []string{"team@clock.example"}, NamedRecipients: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = channels })
	ctx := t.Context()
	const jane = "jane@clock.example"
	silent, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", "a team without people", "")
	if err != nil {
		t.Fatal(err)
	}
	person, err := h.srv.orch.CreateOwner(ctx, h.tenant, "user", "jane", jane)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return h.store.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: h.tenant, Subject: jane, Email: jane,
			Roles: []string{"operator"}, Source: "manual", Status: "active", CreatedAt: now, UpdatedAt: now, EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, query, args...)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	revoked := func(owner, name string, count, hours int) {
		t.Helper()
		exec(`INSERT INTO certificates (id, tenant_id, owner_id, subject, fingerprint, status, revocation_reason, revoked_at)
			SELECT gen_random_uuid(), $1, $2, 'CN=' || $3::text || i, $3::text || i, 'revoked', 'keyCompromise', now() - make_interval(hours => $5::int)
			  FROM generate_series(1, $4::int) i`, h.tenant, owner, name, count, hours)
	}
	revoked(person.ID, "janes-", 1, 1)
	revoked(silent.ID, "silent-", 500, 2)
	// The first sweep tells those who watch about the five hundred; the second goes on
	// where it stopped and reaches Jane.
	for range 2 {
		if _, err := h.srv.runKeyCompromiseNoticesAt(ctx, now); err != nil {
			t.Fatal(err)
		}
	}
	var toJane, toWatchers int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE convert_from(payload, 'UTF8')::jsonb->'recipient'->>'email' = $2),
			count(*) FILTER (WHERE idempotency_key LIKE 'key-compromise:%:watchers')
			  FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'key-compromise:%'`, h.tenant, jane).Scan(&toJane, &toWatchers)
	}); err != nil {
		t.Fatal(err)
	}
	if toJane != 1 || toWatchers != 500 {
		t.Fatalf("Jane got %d notices and those who watch %d, want 1 and 500", toJane, toWatchers)
	}
	if told, err := h.srv.runKeyCompromiseNoticesAt(ctx, now); err != nil || told != 0 {
		t.Fatalf("a further sweep tells %d again: %v", told, err)
	}
}
