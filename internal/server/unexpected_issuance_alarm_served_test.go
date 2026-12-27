// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/discovery/ctmonitor"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

type srAlarmChannel struct {
	name string
	mu   sync.Mutex
	got  []notify.Alert
}

func (c *srAlarmChannel) Name() string { return c.name }

func (c *srAlarmChannel) Notify(_ context.Context, alert notify.Alert) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got = append(c.got, alert)
	return nil
}

func (c *srAlarmChannel) take() []notify.Alert {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.got
	c.got = nil
	return out
}

// Somebody who runs the small site a-party.example.test gets a certificate for it and for
// pay.example.test from a public CA. The certificate shows up in a log. The security team has the
// rule for its workspace; the owner of the small site has a rule of his own.
func TestServedUnexpectedIssuanceAlarmAlwaysReachesThoseWhoWatch(t *testing.T) {
	security, small := &srAlarmChannel{name: "slack"}, &srAlarmChannel{name: "teams"}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.NotificationChannels = []notify.Notifier{security, small} })
	ctx := t.Context()
	tok := seedScopedToken(t, h.store, h.tenant, "notifications:read", "notifications:write")
	owner := func(name, site string) store.Owner {
		t.Helper()
		o, err := h.srv.orch.CreateOwner(ctx, h.tenant, "team", name, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.srv.orch.CreateIdentity(ctx, h.tenant, store.Identity{Kind: store.KindX509Certificate, Name: site, OwnerID: o.ID}); err != nil {
			t.Fatal(err)
		}
		return o
	}
	owner("payments", "pay.example.test")
	party := owner("party committee", "a-party.example.test")
	for key, rule := range map[string]map[string]any{
		"srAlarm-team":  {"name": "security team", "scope_kind": "workspace", "scope_ref": "trust-operations", "default_channels": []string{"slack"}},
		"srAlarm-party": {"name": "party committee", "scope_kind": "owner", "scope_ref": "owner/" + party.ID, "default_channels": []string{"teams"}},
	} {
		if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/notification-routing-policies", tok, key, rule); status != http.StatusCreated {
			t.Fatalf("setup: rule %s: %d %s", key, status, body)
		}
	}
	raise := func(serial string, names ...string) (team, committee []notify.Alert) {
		t.Helper()
		if err := ctmonitor.NewStoreAlerter(h.store, h.srv.outbox).Raise(ctx, h.tenant, ctmonitor.Finding{LogURL: "https://ct.example/log", Index: 7,
			Subject: "CN=" + names[0], Issuer: "CN=Some Public CA", Serial: serial, Fingerprint: "fp-" + serial, DNSNames: names,
			MatchedDomain: "example.test", NotAfter: time.Now().Add(90 * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
		return security.take(), small.take()
	}
	team, committee := raise("01", "pay.example.test")
	if len(team) != 1 || len(committee) != 0 {
		t.Fatalf("setup: a certificate for the payments site alone: the security team hears %d, the committee %d", len(team), len(committee))
	}
	for i, names := range [][]string{{"a-party.example.test", "pay.example.test"}, {"pay.example.test", "a-party.example.test"}} {
		team, committee = raise(fmt.Sprintf("1%d", i), names...)
		if len(team) != 1 || len(committee) != 1 {
			t.Fatalf("%v: the security team hears %d, the committee %d, want both once", names, len(team), len(committee))
		}
		for _, owner := range []string{"payments", "party committee"} {
			if !strings.Contains(team[0].Detail, owner) {
				t.Fatalf("%v: the alarm does not name the owner %q: %s", names, owner, team[0].Detail)
			}
		}
	}
}
