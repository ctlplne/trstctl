// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
)

// Follow each SMTP receipt to the exact row as a tenant would. Both messages
// refer to one certificate, but only the named responder can accept the second.
func TestServedExpiryMailSelectsExactTenantReceipt(t *testing.T) {
	f := setupWritableResponder(t)
	const console = "https://trstctl.example.test"
	f.h.srv.notifications.SetPublicOrigin(console) // server.public_origin
	f.run(t)
	if len(f.relay.envelopes) != 2 {
		t.Fatalf("expected the team and the responder to receive mail, got %d", len(f.relay.envelopes))
	}
	keys := map[string]string{responseTeam: "expiry:", responseOwner: "expiry-person:"}
	for range 2 {
		capture := <-f.relay.envelopes
		msg, err := mail.ReadMessage(strings.NewReader(capture.message))
		if err != nil {
			t.Fatal(err)
		}
		to, err := msg.Header.AddressList("To")
		if err != nil || len(to) != 1 {
			t.Fatal("expected one delivery address")
		}
		prefix, ok := keys[to[0].Address]
		if !ok {
			t.Fatal("unexpected or duplicate delivery")
		}
		delete(keys, to[0].Address)
		body, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
		if err != nil {
			t.Fatal(err)
		}
		row := f.notice(t, prefix+f.cert.ID)
		shown := fmt.Sprint(shownOutboxID(f.h.tenant, row.ID))
		status, detail := secretsReq(t, f.h, http.MethodGet, "/api/v1/notifications/"+shown, f.admin, nil)
		var notice struct {
			ID            string                         `json:"id"`
			TenantID      string                         `json:"tenant_id"`
			CertificateID string                         `json:"certificate_id"`
			Kind          string                         `json:"kind"`
			Destination   string                         `json:"destination"`
			ReadAt        *time.Time                     `json:"read_at"`
			Deliveries    []struct{ ID, Channel string } `json:"deliveries"`
		}
		if status != http.StatusOK || json.Unmarshal(detail, &notice) != nil || notice.ID != shown || notice.TenantID != f.h.tenant || notice.CertificateID != f.cert.ID || notice.Kind != notify.KindCertificateExpiry || notice.Destination != row.Destination || notice.ReadAt != nil {
			t.Fatalf("warning mismatch on read, status %d", status)
		}
		if len(notice.Deliveries) != 1 || notice.Deliveries[0].Channel != "email" {
			t.Fatal("expected one email receipt")
		}
		digest, ok := strings.CutPrefix(notice.Deliveries[0].ID, "notification.delivery:")
		path := console + "/notifications?expiry=" + shown + "&certificate=" + f.cert.ID + "&delivery=" + digest
		if !ok || len(digest) != 64 || !strings.Contains(string(body), path) || strings.Count(string(body), "/notifications?") != 1 || !strings.Contains(string(body), notify.TimeText(*f.cert.NotAfter)) {
			t.Fatalf("email did not select the signed-in tenant's %s warning and exact expiry", row.Destination)
		}
	}
	f.checkResponse(t, f.notice(t, "expiry-person:"+f.cert.ID), "waiting", "")
}
