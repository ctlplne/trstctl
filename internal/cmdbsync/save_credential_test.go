// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/events"
)

// An unavailable key must not create a draft or redirect an existing
// instance. Replaying events must agree with the result of the failed save.
func TestSaveWaitsForProtectedCredential(t *testing.T) {
	w := newWorld(t)
	original, next := startStandIn(t, "127.0.0.1:0"), startStandIn(t, "127.0.0.1:0")
	id := uuid.NewString()
	save := func(create bool, s Settings) error {
		t.Helper()
		credential := Credential("stand-in-pass")
		_, err := w.s.Save(w.ctx, w.tenant, id, SaveRequest{Settings: s, Credential: credential}, create, true)
		if !bytes.Equal(credential, make([]byte, len(credential))) {
			t.Fatal("credential was retained after save")
		}
		return err
	}
	settings := w.settings(original, "original")
	w.s.Crypto = nil
	if err := save(true, settings); err == nil {
		t.Fatal("created an instance without sealing the credential")
	}
	if _, err := w.s.instance(w.ctx, w.tenant, id); !errors.Is(err, ErrNotFound) {
		t.Errorf("failed creation persisted an instance: %v", err)
	}
	w.restart()
	w.must(save(true, settings))
	w.s.Crypto = nil
	if err := save(false, w.settings(next, "replacement")); err == nil {
		t.Fatal("changed the destination without sealing the new credential")
	}
	w.restart()
	verify := func() {
		t.Helper()
		saved := w.instance(id)
		if saved.Settings.Name != settings.Name || saved.Settings.URL != settings.URL {
			t.Error("failed update changed the saved destination")
		}
		if _, err := w.s.Preview(w.ctx, w.tenant, id); err != nil {
			t.Errorf("previous credential no longer works: %v", err)
		}
	}
	verify()
	projection := NewProjection(w.st)
	w.must(projection.Reset(w.ctx))
	var saves int
	w.must(w.log.Replay(w.ctx, 0, func(e events.Event) error {
		if e.TenantID == w.tenant && e.Type == EventInstanceSaved {
			saves++
			if bytes.Contains(e.Data, []byte("stand-in-pass")) {
				t.Error("save event includes a credential")
			}
		}
		return projection.Apply(w.ctx, e)
	}))
	if saves != 1 {
		t.Errorf("got %d instance saves, want only the accepted creation", saves)
	}
	verify()
	w.must(save(false, w.settings(next, "replacement")))
	_, err := w.s.Preview(w.ctx, w.tenant, id)
	w.must(err)
	if original.written() != 0 || next.written() != 0 {
		t.Fatal("draft or preview wrote to ServiceNow")
	}
}
