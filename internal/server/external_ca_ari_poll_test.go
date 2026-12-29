// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"
	"time"
)

func TestARIPollFollowsTheCAWithinTheCertificatesLife(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct{ hint, lifetime, want time.Duration }{
		{6 * time.Hour, 90 * day, 6 * time.Hour},
		{6 * time.Hour, 24 * time.Hour, time.Hour},
		{6 * time.Hour, 20 * time.Minute, time.Minute},
		{48 * time.Hour, 90 * day, day},
		{0, 90 * day, 6 * time.Hour},
		{5 * time.Second, 90 * day, time.Minute},
	} {
		if got := boundedARIPoll(c.hint, c.lifetime); got != c.want {
			t.Errorf("boundedARIPoll(%s, %s) = %s, want %s", c.hint, c.lifetime, got, c.want)
		}
	}
	for link, want := range map[string]string{
		"https://ca.example/why": "https://ca.example/why", "javascript:alert(1)": "", "https://user:pw@ca.example/": "", "": "",
	} {
		if got := explanationLink(link); got != want {
			t.Errorf("explanationLink(%q) = %q, want %q", link, got, want)
		}
	}
}
