// SPDX-License-Identifier: BUSL-1.1

package notify_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/notify/opsgenie"
	"trstctl.com/trstctl/internal/notify/pagerduty"
	"trstctl.com/trstctl/internal/notify/siem"
	"trstctl.com/trstctl/internal/notify/slack"
	"trstctl.com/trstctl/internal/notify/sms"
	"trstctl.com/trstctl/internal/notify/teams"
	"trstctl.com/trstctl/internal/notify/webhook"
)

func TestChannelTestBindingsTrackOnlySelectedFamilyAndLoadedDestination(t *testing.T) {
	key, err := seal.NewLocalKEK(bytes.Repeat([]byte{0x55}, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	const a = "https://notifications.example.test/first"
	const b = "https://notifications.example.test/second"
	first, second := []byte("fixture-one"), []byte("fixture-two")
	pager := func(k []byte) notify.Notifier {
		c, err := pagerduty.New(k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	ops := func(k []byte) notify.Notifier {
		c, err := opsgenie.New(k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	emailTo := func(to string) notify.Notifier {
		return email.New("relay.test:25", "sender@example.test", []string{to})
	}
	bind := func(ch ...notify.Notifier) notify.ChannelTestBindings {
		b, err := notify.BindServerChannelTests(ch, key.KeyedDigest)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := [][3]notify.Notifier{
		{slack.New(a), slack.New(a), slack.New(b)},
		{teams.New(a), teams.New(a), teams.New(b)},
		{siem.New(a, first), siem.New(a, first), siem.New(a, second)},
		{webhook.New(a, first), webhook.New(a, first), webhook.New(b, first)},
		{sms.New(a, "one", []string{"two"}, first), sms.New(a, "one", []string{"two"}, first), sms.New(a, "one", []string{"three"}, first)},
		{emailTo("one@example.test"), emailTo("one@example.test"), emailTo("two@example.test")},
		{pager(first), pager(first), pager(second)},
		{ops(first), ops(first), ops(second)},
	}
	for _, set := range cases {
		name := set[0].Name()
		got := bind(set[0]).For(name)
		if !strings.HasPrefix(got, "process:v1:") || got != bind(set[1]).For(name) || got == bind(set[2]).For(name) {
			t.Errorf("%s binding changed on restart or ignored a destination change", name)
		}
	}
	if bind(slack.New(a), teams.New(a)).For("teams") != bind(slack.New(b), teams.New(a)).For("msteams") {
		t.Error("unrelated change invalidated Teams")
	}
	if bind(slack.New(a)).For("slack") == bind(teams.New(a)).For("msteams") {
		t.Error("channel domain missing")
	}
	broken := func([]byte, []byte) ([]byte, error) { return nil, errors.New("offline") }
	if _, err := notify.BindServerChannelTests([]notify.Notifier{slack.New(a)}, broken); err == nil {
		t.Error("failed digest silently downgraded to an unbound test")
	}
}

func TestChannelTestBindingNeverLeavesTheDispatcher(t *testing.T) {
	sink := &capturingNotifier{name: "webhook"}
	b, err := notify.BindServerChannelTests([]notify.Notifier{sink}, nil)
	if err != nil {
		t.Fatal(err)
	}
	d := notify.NewDispatcher(sink)
	d.SetChannelTestBindings(b)
	send := func(binding string) error {
		payload, err := json.Marshal(notify.Alert{TenantID: "t1", Kind: notify.KindNotificationChannelTest, TargetChannel: sink.name, TestChannelBinding: binding, OperationID: "test-command"})
		if err != nil {
			t.Fatal(err)
		}
		return d.Dispatch(t.Context(), payload)
	}
	if err := send(notify.ServerChannelBinding); err == nil || len(sink.got) != 0 {
		t.Fatal("accepted a stale source-only command")
	}
	if err := send(b.For(sink.name)); err != nil || len(sink.got) != 1 || sink.got[0].TestChannelBinding != "" {
		t.Fatalf("binding leaked to receiver or delivery failed: %v", err)
	}
}
