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
		if !strings.Contains(string(body), "private key was compromised") {
			continue
		}
		if !strings.Contains(string(body), "What you have to do") || !strings.Contains(string(body), cert.Serial) {
			t.Fatalf("notice does not say what to do: %s", body)
		}
		told = append(told, msg.Header.Get("To"))
	}
	slices.Sort(told)
	if len(told) != 2 || !strings.Contains(told[0], people[0]) || !strings.Contains(told[1], people[1]) {
		t.Fatalf("personal notices went to %v, want %v once each", told, people)
	}
}
