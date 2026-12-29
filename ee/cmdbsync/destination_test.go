// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/uuid"
)

// The saved password goes only where it was given for. Another certificate authority or
// another private network can put somebody else's server behind the same address, so it is
// asked for again, and whoever approves the switching on reads both.
func TestThePasswordIsBoundToItsAuthorityAndNetwork(t *testing.T) {
	w := newWorld(t)
	sn, other := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	id := uuid.NewString()
	_, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: w.settings(sn, "production"), Credential: Credential("stand-in-pass")}, true, true)
	w.must(err)
	for what, change := range map[string]func(*Settings){
		"authority": func(s *Settings) { s.CAPEM = other.CA },
		"network":   func(s *Settings) { s.PrivateEgress = []string{"127.0.0.0/8"} },
	} {
		settings := w.settings(sn, "production")
		change(&settings)
		w.s.Ceiling = []string{"127.0.0.0/8"}
		if _, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: settings}, false, true); err == nil || !strings.Contains(err.Error(), "password") {
			t.Errorf("another %s without the password: %v", what, err)
		}
		moved := settings
		moved.Name = "production"
		if slices.Equal(credentialAAD(w.tenant, id, moved), credentialAAD(w.tenant, id, w.settings(sn, "production"))) {
			t.Errorf("the sealed password opens for another %s", what)
		}
	}
	_, err = w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	_, lines, err := w.s.ReadyToEnable(w.ctx, w.tenant, id)
	w.must(err)
	read := strings.Join(lines, "\n")
	for _, want := range []string{"trusts for this address only: certificate of ", "SHA-256 ", "reaches the private networks: 127.0.0.1/32"} {
		if !strings.Contains(read, want) {
			t.Errorf("the approver does not read %q:\n%s", want, read)
		}
	}
}

func TestWhatServiceNowSendsIsBoundedAndCleaned(t *testing.T) {
	got := flatten(map[string]any{"sys_id": strings.Repeat("f", 1<<20), "name": "a\nb\u202ec\x00" + strings.Repeat("x", 1<<20)})
	if got["sys_id"] != "" {
		t.Errorf("an ID that is none stayed: %d characters", len(got["sys_id"]))
	}
	if n := utf8.RuneCountInString(got["name"]); n > valueLimit+1 || !strings.HasPrefix(got["name"], "a b c x") {
		t.Errorf("name = %d characters, %.20q", n, got["name"])
	}
	id := strings.Repeat("0a", 16)
	if got := flatten(map[string]any{"sys_id": id}); got["sys_id"] != id {
		t.Errorf("sys_id = %q", got["sys_id"])
	}
}
