// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
)

type toLines struct{ to [][]string }

func (s *toLines) Send(_ context.Context, _ string, to []string, _ []byte) error {
	s.to = append(s.to, append([]string(nil), to...))
	return nil
}

// Every notice about an owner's credential also reaches the address of the owner record,
// whatever kind of owner it is, with no account needed.
func TestServedEveryNoticeReachesTheOwnersAddress(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{})
	ctx := t.Context()
	sent := &toLines{}
	dispatcher := notify.NewDispatcher(email.New("smtp.example:587", "alerts@clock.example", []string{"team@clock.example"},
		email.WithSender(sent), email.WithNamedRecipients()))
	dispatcher.SetOwnerDirectory(h.store)
	n := 0
	for _, ownerKind := range []string{"user", "team", "workload", "service", "vendor"} {
		address := "owner-" + ownerKind + "@clock.example"
		owner, err := h.srv.orch.CreateOwner(ctx, h.tenant, ownerKind, "payments "+ownerKind, address)
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []string{notify.KindRenewalFailed, notify.KindRenewalRecovered, notify.KindRevokedInService,
			notify.KindHostFileChanged, notify.KindCertificateEnded, notify.KindDeliveryFailed, notify.KindEndpointVerificationFailed,
			notify.KindCertificateExpiry} {
			n++
			before := len(sent.to)
			payload, err := json.Marshal(notify.Alert{Kind: kind, TenantID: h.tenant, OwnerID: owner.ID, Subject: "pay.example.test",
				Severity: notify.AlertSeverityWarning, Detail: "something happened", NotAfter: time.Now().Add(time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			if err := dispatcher.DispatchMessage(ctx, notify.DeliveryMessage{TenantID: h.tenant, Destination: "notification.test",
				IdempotencyKey: "told-" + ownerKind + "-" + kind, Payload: payload}); err != nil {
				t.Fatalf("%s for a %s owner: %v", kind, ownerKind, err)
			}
			if len(sent.to) != before+1 {
				t.Fatalf("%s for a %s owner: not sent once", kind, ownerKind)
			}
			// The expiry warning has its own personal request, which is off here.
			want := kind != notify.KindCertificateExpiry
			if got := sent.to[before]; !slices.Contains(got, "team@clock.example") || slices.Contains(got, address) != want {
				t.Errorf("%s for a %s owner went to %v", kind, ownerKind, strings.Join(got, ", "))
			}
		}
		// The notice that is addressed to one person: a stolen key.
		resolver := dispatcher.ContactResolver(h.store)
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			record, err := h.store.GetOwner(ctx, h.tenant, owner.ID)
			if err != nil {
				return err
			}
			told, err := resolver.ToldPersonallyTx(ctx, tx, h.tenant, record)
			if err != nil || len(told) != 1 || told[0].Email != address || told[0].Role != notify.RoleOwner {
				t.Errorf("a %s owner is told personally as %+v (%v)", ownerKind, told, err)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}
