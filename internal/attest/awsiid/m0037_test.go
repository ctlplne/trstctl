// SPDX-License-Identifier: BUSL-1.1

package awsiid

import (
	"context"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

func TestM0037PendingTimeWindow(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	mk := func(pending string) ([]byte, []byte) {
		doc := []byte(`{"instanceId":"i-1","accountId":"1","region":"r","pendingTime":"` + pending + `"}`)
		sig, root, err := crypto.SignCMS(doc)
		if err != nil {
			t.Fatal(err)
		}
		return sig, root
	}
	cases := []struct {
		name, pending string
		maxAge        time.Duration
		ok            bool
	}{
		{"recent", "2026-12-01T11:00:00Z", time.Hour * 2, true},
		{"too old", "2026-11-01T11:00:00Z", time.Hour * 2, false},
		{"old but no max age", "2025-01-01T00:00:00Z", 0, true},
		{"future", "2026-12-02T11:00:00Z", 0, false},
		{"malformed", "yesterday", 0, false},
	}
	for _, c := range cases {
		sig, root := mk(c.pending)
		a := &Attestor{Roots: [][]byte{root}, MaxAge: c.maxAge, Now: func() time.Time { return now }}
		_, err := a.Attest(context.Background(), sig)
		if (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}
