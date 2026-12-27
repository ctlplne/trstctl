// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"io"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// A certificate revoked for key compromise is told to the person who answers for
// it and to the deputy, once each, by their own mail.
func TestServedKeyCompromiseTellsTheResponsiblePersonAndTheDeputy(t *testing.T) {
	relay := startSMTPRelayCapture(t, make(chan smtpCapture, 64))
	cfg := config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr, From: "alerts@clock.example", To: []string{"team@clock.example"}, NamedRecipients: true}}
	channels, err := notificationChannelsFromConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := newHealingHost(t, "key-compromise-notice.test", "720h", nil, func(d *Deps) { d.NotificationChannels = channels })
	ctx := t.Context()
	cert, err := host.store.GetCertificateByFingerprint(ctx, host.tenant, host.issueFirst())
	if err != nil || cert.OwnerID == nil {
		t.Fatalf("issued certificate %+v, %v", cert, err)
	}
	people := []string{"jane@clock.example", "olivia@clock.example"}
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		for i, person := range people {
			if err := host.store.ApplyTenantMemberUpsertedTx(ctx, tx, store.TenantMember{TenantID: host.tenant, Subject: person, Email: person,
				Roles: []string{"operator"}, Source: "manual", Status: "active", CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), EventSequence: uint64(i + 1)}); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE owners SET kind = 'user', email = $3, escalation_chain = jsonb_build_array($4::text) WHERE tenant_id = $1 AND id = $2`,
			host.tenant, *cert.OwnerID, people[0], people[1])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	host.revokeServed("keyCompromise")
	for range 2 {
		if _, err := host.srv.runKeyCompromiseNoticesAt(ctx, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if err := host.srv.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	var told []string
	teamTold := 0
	for len(relay.envelopes) > 0 {
		capture := <-relay.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(capture.message))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "for compromise (keyCompromise)") {
			teamTold++
		}
		if !strings.Contains(string(body), "private key was compromised") {
			continue
		}
		if !strings.Contains(string(body), "What you have to do") || !strings.Contains(string(body), cert.Serial) {
			t.Fatalf("notice does not say what to do: %s", body)
		}
		told = append(told, msg.Header.Get("To"))
	}
	slices.Sort(told)
	// The team hears of the act once, also across two sweeps.
	if teamTold != 1 {
		t.Errorf("the team was told of the act %d times, want once", teamTold)
	}
	if len(told) != 2 || !strings.Contains(told[0], people[0]) || !strings.Contains(told[1], people[1]) {
		t.Fatalf("personal notices went to %v, want %v once each", told, people)
	}
}

// A mass revocation is one act: one message to the team and one to each person, however many
// certificates it takes back and however long that lasts. The next act is told again.
func TestServedOneActOfCompromiseIsOneMessage(t *testing.T) {
	relay := startSMTPRelayCapture(t, make(chan smtpCapture, 64))
	channels, err := notificationChannelsFromConfig(config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr,
		From: "alerts@clock.example", To: []string{"team@clock.example"}, NamedRecipients: true}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = channels })
	ctx := t.Context()
	owner := store.Owner{ID: "22000000-0000-4000-8000-0000000009a1", TenantID: h.tenant, Kind: store.OwnerUser, Name: "Jane", Email: "jane@clock.example"}
	if err := h.store.UpsertOwner(ctx, owner); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Second)
	revoke := func(name string, first time.Time, count int) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, owner_id, subject, serial, fingerprint, status, revocation_reason, revoked_at)
				SELECT gen_random_uuid(), $1, $2, $3 || n, $3 || n, encode(sha256(($3 || n)::bytea), 'hex'), 'revoked', 'keyCompromise', $4::timestamptz + n * interval '1 second'
				  FROM generate_series(0, $5::int - 1) AS n`, h.tenant, owner.ID, name, first, count)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	told := func(at time.Time) (team, people int) {
		t.Helper()
		if _, err := h.srv.runKeyCompromiseNoticesAt(ctx, at); err != nil {
			t.Fatal(err)
		}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE idempotency_key LIKE 'compromise-act:%'), count(*) FILTER (WHERE idempotency_key LIKE $2)
				FROM outbox WHERE tenant_id = $1`, h.tenant, store.KeyCompromiseNoticePrefix+"%").Scan(&team, &people)
		}); err != nil {
			t.Fatal(err)
		}
		return team, people
	}
	revoke("a", start, 700)
	if team, people := told(start.Add(20 * time.Second)); team != 0 || people != 0 {
		t.Fatalf("told in the middle of its first minute: team %d, people %d", team, people)
	}
	for _, after := range []time.Duration{2 * time.Minute, 5 * time.Minute, 30 * time.Minute} {
		if team, people := told(start.Add(after)); team != 1 || people != 1 {
			t.Fatalf("after %s: team %d, people %d, want one each", after, team, people)
		}
	}
	var detail string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8')::jsonb ->> 'detail' FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'compromise-act:%'`, h.tenant).Scan(&detail)
	}); err != nil || !strings.Contains(detail, "700 certificates") {
		t.Fatalf("the team's message: %q %v", detail, err)
	}
	// Half an hour later somebody revokes one more: that is another act.
	revoke("b", start.Add(45*time.Minute), 1)
	if team, people := told(start.Add(46 * time.Minute)); team != 2 || people != 2 {
		t.Fatalf("a second act: team %d, people %d, want two each", team, people)
	}
}
