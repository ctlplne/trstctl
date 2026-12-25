// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
)

// Each new message goes through the real dispatcher to a real SMTP receiver, and arrives
// once, however many sweeps and replicas look at the same facts.
func TestServedNewNoticesArriveOnce(t *testing.T) {
	relay := startSMTPRelayCapture(t, make(chan smtpCapture, 64))
	cfg := config.Notifications{Email: config.NotificationEmail{Enabled: true, SMTPAddr: relay.addr, From: "alerts@clock.example", To: []string{"ops@clock.example"}}}
	channels, err := notificationChannelsFromConfig(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	host := newHealingHost(t, "clock-notice.test", "720h", nil, func(d *Deps) { d.NotificationChannels = channels })
	ctx := t.Context()
	fingerprint := host.issueFirst()
	_ = fingerprint

	// A signed certificate that the service refuses leaves the renewal failing.
	host.reload = regularHostCommand(t, "/usr/bin/false")
	host.startRenewal("refused")
	if channel := host.pass("refused"); channel.lastOutcome != transport.JobOutcomeFailed {
		t.Fatalf("the renewal did not fail: %q %q", channel.lastOutcome, channel.lastDetail)
	}
	if host.status() != "renewal_failed" {
		t.Fatalf("identity is %s", host.status())
	}
	mails := func() []string {
		t.Helper()
		if err := host.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		var out []string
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
			out = append(out, msg.Header.Get("Subject")+"\n"+string(body))
		}
		return out
	}
	count := func(all []string, say string) (n int) {
		for _, m := range all {
			if strings.Contains(m, say) {
				n++
			}
		}
		return n
	}
	mails() // the failure notice itself
	race := func(sweep func()) {
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); sweep() }()
		}
		wg.Wait()
		sweep()
	}

	// 1. A failing renewal, at each mark.
	serving := host.serving()
	var since time.Time
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT min(occurred_at) FROM identity_transitions WHERE tenant_id = $1 AND identity_id = $2 AND to_state = 'renewal_failed'`,
			host.tenant, host.identityID).Scan(&since)
	}); err != nil {
		t.Fatal(err)
	}
	left := serving.NotAfter.Sub(since)
	for i, mark := range []time.Time{serving.NotAfter.Add(-left / 2), serving.NotAfter.Add(-left / 4), serving.NotAfter} {
		race(func() {
			if _, err := host.srv.runFailingRenewalRemindersAt(ctx, mark.Add(time.Minute)); err != nil {
				t.Error(err)
			}
		})
		if got := count(mails(), "still fails"); got != 1 {
			t.Fatalf("mark %d: %d reminders arrived, want 1", i+1, got)
		}
		race(func() { _, _ = host.srv.runFailingRenewalRemindersAt(ctx, mark.Add(2*time.Minute)) })
		if got := count(mails(), "still fails"); got != 0 {
			t.Fatalf("mark %d: a second look sent %d more", i+1, got)
		}
	}

	// 2. The agent that renews this site has been quiet.
	quietSince := time.Now().UTC().Add(-15 * 24 * time.Hour) // the lead of a 30-day certificate is ten days
	if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE agents SET last_seen_at = $3 WHERE tenant_id = $1 AND id = $2::uuid`, host.tenant, agentRowID(host.tenant, host.agent), quietSince)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The query finds what it should and nothing else.
	cut := time.Now().UTC().Add(-time.Hour)
	listed := func(tenant string) int {
		t.Helper()
		agents, err := host.store.ListOfflineAgents(ctx, tenant, cut)
		if err != nil {
			t.Fatal(err)
		}
		return len(agents)
	}
	if listed(host.tenant) != 1 {
		t.Fatalf("the quiet agent with a site is not listed")
	}
	if n := listed("00000000-0000-4000-8000-0000000000aa"); n != 0 {
		t.Fatalf("another tenant sees %d agents of this one", n)
	}
	agentID := agentRowID(host.tenant, host.agent)
	for _, hide := range []struct{ name, set, undo string }{
		{"a disabled destination", `UPDATE deployment_targets SET enabled = false WHERE tenant_id = $1`, `UPDATE deployment_targets SET enabled = true WHERE tenant_id = $1`},
		{"a retired identity", `UPDATE identities SET status = 'retired' WHERE tenant_id = $1`, `UPDATE identities SET status = 'renewal_failed' WHERE tenant_id = $1`},
		{"an offboarded agent", `UPDATE agents SET offboarded_at = now() WHERE tenant_id = $1`, `UPDATE agents SET offboarded_at = NULL WHERE tenant_id = $1`},
		{"an agent without sites", `UPDATE deployment_targets SET config = config - 'required_agent_id' WHERE tenant_id = $1`,
			`UPDATE deployment_targets SET config = config || jsonb_build_object('required_agent_id', '` + agentID + `') WHERE tenant_id = $1`},
	} {
		exec := func(query string) {
			t.Helper()
			if err := host.store.WithTenant(ctx, host.tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, query, host.tenant)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		exec(hide.set)
		if n := listed(host.tenant); n != 0 {
			t.Fatalf("%s: %d agents listed, want none", hide.name, n)
		}
		exec(hide.undo)
		if n := listed(host.tenant); n != 1 {
			t.Fatalf("after undoing %s the agent is not listed again", hide.name)
		}
	}
	// A control plane that has just started saw nobody while it was off, so it waits.
	if n, err := host.srv.runOfflineAgentNoticesAt(ctx, time.Now().UTC()); err != nil || n != 0 {
		t.Fatalf("a control plane that has just started reported %d agents as offline, %v", n, err)
	}
	host.srv.startedAt = time.Now().UTC().Add(-2 * time.Hour)
	race(func() {
		if _, err := host.srv.runOfflineAgentNoticesAt(ctx, time.Now().UTC()); err != nil {
			t.Error(err)
		}
	})
	got := mails()
	if count(got, "has not reported since") != 1 || count(got, "clock-notice.test") < 1 || count(got, "1 site") != 1 {
		t.Fatalf("the offline agent notice arrived %d times, want 1 naming the site:\n%v", count(got, "has not reported since"), got)
	}
	race(func() { _, _ = host.srv.runOfflineAgentNoticesAt(ctx, time.Now().UTC().Add(time.Hour)) })
	if n := count(mails(), "has not reported since"); n != 0 {
		t.Fatalf("a later look sent %d more", n)
	}

	// 3. The certificate in service ended while nobody looked.
	after := serving.NotAfter.Add(time.Hour)
	race(func() {
		if _, err := host.srv.runEndedInServiceNoticesAt(ctx, after); err != nil {
			t.Error(err)
		}
	})
	if n := count(mails(), "ended without a warning"); n != 1 {
		t.Fatalf("the ended-certificate notice arrived %d times, want 1", n)
	}
	announced, err := host.store.AnnouncedCertificateEnds(ctx, host.tenant, notify.DestinationCertificateEnded)
	if err != nil || announced.Unix() != serving.NotAfter.Unix() {
		t.Fatalf("the notice covers ends up to %s, want %s: %v", announced, serving.NotAfter, err)
	}
	host.srv.endedInServiceUntil.Store(0) // a restarted control plane looks at the same days again
	race(func() { _, _ = host.srv.runEndedInServiceNoticesAt(ctx, after.Add(time.Minute)) })
	if n := count(mails(), "ended without a warning"); n != 0 {
		t.Fatalf("a restarted control plane sent %d more", n)
	}
}
