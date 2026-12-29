// SPDX-License-Identifier: BUSL-1.1

package email_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/tenantview"
)

func TestExpiryMailNamesTheExactDeliveredWarning(t *testing.T) {
	const cert = "5545c3db-5244-4de3-ad1a-a64cef82dc5e"
	const tenant = "team-evaluation"
	physical := int64(516787491721)
	shown := tenantview.MaskID(tenant, tenantview.OutboxID, physical)
	digest := strings.Repeat("ab", 32)
	alert := notify.Alert{TenantID: tenant, Kind: notify.KindCertificateExpiry, Subject: "CN=payments.example.test", CertificateID: cert, Serial: "42", NotAfter: time.Date(2027, 1, 20, 1, 6, 6, 0, time.FixedZone("test", 19800))}
	binding := notify.NotificationDeliveryReceipt{ID: "notification.delivery:" + digest, Channel: "email", Destination: notify.DestinationExpiry, TenantID: tenant, OutboxID: &physical, PayloadDigest: strings.Repeat("ac", 32)}
	send := func(t *testing.T, a notify.Alert, receipt notify.NotificationDeliveryReceipt) string {
		t.Helper()
		fake := &fakeSender{}
		channel := email.New("unused:25", "sender@example.test", []string{"team@example.test"}, email.WithSender(fake), email.WithNamedRecipients())
		if err := channel.NotifyDelivery(t.Context(), a, receipt); err != nil {
			t.Fatal(err)
		}
		_, subject, body := readNotificationMail(t, fake.Message())
		if strings.Contains(subject, "/notifications") {
			t.Fatal("path belongs in the body")
		}
		return body
	}
	path := fmt.Sprintf("/notifications?expiry=%d&certificate=%s&delivery=%s", shown, cert, digest)
	for _, named := range []bool{false, true} {
		a, r := alert, binding
		if named {
			a.Recipient = &notify.AlertRecipient{Kind: "user", Subject: "operator", Email: "person@example.test"}
			r.Destination = notify.DestinationExpiryOwner
		}
		// The installation knows its public address: the mail ends with the whole link.
		linked := a
		linked.LinkBase = "https://trstctl.example.test"
		got := send(t, linked, r)
		if !strings.HasSuffix(strings.TrimSpace(got), "https://trstctl.example.test"+path) || !strings.Contains(got, "2027-01-19 19:36:06 UTC") || !strings.Contains(got, "Certificate ID "+cert) {
			t.Errorf("named=%v: missing exact reference or UTC expiry in %q", named, got)
		}
		if strings.Contains(got, "expiry=516787491721&") || strings.Contains(got, r.PayloadDigest) {
			t.Error("unexpected internal row number or payload digest")
		}
		// It does not: a relative path leads nowhere, so the mail says where to look.
		got = send(t, a, r)
		if strings.Contains(got, "/notifications?") || strings.Contains(got, "http") || strings.Contains(got, "public_origin") ||
			!strings.Contains(got, "open Certificates and search for serial number 42") || !strings.Contains(got, "Certificate ID "+cert) {
			t.Errorf("named=%v: no usable words instead of a link in %q", named, got)
		}
	}
	for _, change := range []string{"other kind", "different tenant", "empty tenant", "bad id", "nil id", "other destination", "not email", "missing receipt", "bad receipt", "noncanonical receipt", "no row", "invalid row"} {
		t.Run(change, func(t *testing.T) {
			a, r := alert, binding
			switch change {
			case "other kind":
				a.Kind = notify.KindRenewalFailed
			case "different tenant":
				r.TenantID = "unrelated"
			case "empty tenant":
				a.TenantID = ""
				r.TenantID = ""
			case "bad id":
				a.CertificateID += "&next=other"
			case "nil id":
				a.CertificateID = "00000000-0000-0000-0000-000000000000"
			case "other destination":
				r.Destination = notify.DestinationRenewalFailure
			case "not email":
				r.Channel = "slack"
			case "missing receipt":
				r.ID = "notification.direct:" + digest
			case "bad receipt":
				r.ID = "notification.delivery:" + strings.Repeat("g", 64)
			case "noncanonical receipt":
				r.ID = "notification.delivery:" + strings.ToUpper(digest)
			case "no row":
				r.OutboxID = nil
			case "invalid row":
				zero := int64(0)
				r.OutboxID = &zero
			}
			if strings.Contains(send(t, a, r), "/notifications?") {
				t.Error("unbound link in expiry mail")
			}
		})
	}
}
