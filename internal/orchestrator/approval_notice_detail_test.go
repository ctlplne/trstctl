// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/notify/email"
	"trstctl.com/trstctl/internal/projections"
)

type captureSender struct{ message string }

func (c *captureSender) Send(_ context.Context, _ string, _ []string, msg []byte) error {
	c.message = string(msg)
	return nil
}

// renderApprovalMail sends the notice the outbox entry carries through the
// email channel and returns the subject and body a reader sees.
func renderApprovalMail(t *testing.T, request projections.ApprovalRequested) (string, string) {
	t.Helper()
	entry, err := approvalRequestOutboxEntry("tenant-1", request)
	if err != nil {
		t.Fatal(err)
	}
	var alert notify.Alert
	if err := json.Unmarshal(entry.Payload, &alert); err != nil {
		t.Fatal(err)
	}
	alert.LinkBase = "https://trstctl.example.test" // the dispatcher sets the installation's public address
	sender := &captureSender{}
	if err := email.New("unused:25", "alerts@example.test", []string{"oncall@example.test"}, email.WithSender(sender)).Notify(t.Context(), alert); err != nil {
		t.Fatal(err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(sender.message))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	reader := io.Reader(parsed.Body)
	if parsed.Header.Get("Content-Transfer-Encoding") == "quoted-printable" {
		reader = quotedprintable.NewReader(reader)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return subject, strings.ReplaceAll(string(body), "\r\n", "\n")
}

func TestApprovalMailSaysWhoAsksForWhat(t *testing.T) {
	expires := time.Date(2026, 12, 21, 11, 30, 0, 0, time.UTC)
	const id = "0b67b2a7-4b1c-4d3e-8a55-0123456789ab"
	for _, tc := range []struct {
		name    string
		request projections.ApprovalRequested
		want    []string
		subject string
	}{
		{
			name: "privileged session",
			request: projections.ApprovalRequested{
				ResourceKind: "pam", ResourceID: "pam:" + id, ResourceName: "ssh/tr24-ssh-direct:user", Action: "activate",
				Requester: "bob", Reason: "INC-4712 check deploy host logs",
				EvidenceRefs: []string{"pam-command-sha256:abc", "pam-ttl-seconds:300", "pam-ssh-principal:deploy"},
			},
			want: []string{
				"bob asks for a privileged session", "Target: ssh tr24-ssh-direct", "Role: user", "Account: deploy",
				"Reason: INC-4712 check deploy host logs", "Lasts: 5 minutes", "Can be approved until: 2026-12-21 11:30 UTC",
				"https://trstctl.example.test/approvals?request=" + id,
			},
			subject: "Approval requested: bob asks for a privileged session",
		},
		{
			name: "check-out",
			request: projections.ApprovalRequested{
				ResourceKind: "pam_checkout", ResourceID: "pam-checkout:" + id, ResourceName: "postgres/orders", Action: "reveal",
				Requester: "bob", Reason: "month-end fix",
				EvidenceRefs: []string{"pam-checkout-account:dba", "pam-checkout-ttl:900"},
			},
			want: []string{"bob asks to check out a vaulted account", "Target: postgres/orders", "Account secret: dba", "Lasts: 15 minutes"},
		},
		{
			name: "certificate",
			request: projections.ApprovalRequested{
				ResourceKind: "identity", ResourceID: "9a2e0000-0000-4000-8000-000000000001", ResourceName: "api.example.com", Action: "revoke",
				Requester: "carol", Reason: "key exposed", FromState: "active", ToState: "revoked",
			},
			want: []string{"carol asks to revoke a certificate", "Certificate: api.example.com", "Change: active to revoked", "Reason: key exposed"},
		},
		{
			name: "secret",
			request: projections.ApprovalRequested{
				ResourceKind: "secret", ResourceID: "secret:x", ResourceName: "payments/api-key", Action: "rotate", Requester: "dave",
				Reason: "authorize exact console application-secret rotate",
			},
			want: []string{"dave asks to rotate a secret", "Secret: payments/api-key"},
		},
		{
			name: "managed key",
			request: projections.ApprovalRequested{
				ResourceKind: "managed_key", ResourceID: "key-7", ResourceName: "signing-key-7", Action: "managedkey:zeroize", Requester: "erin",
				Reason: "retired",
			},
			want: []string{"erin asks to zeroize a managed key", "Key: signing-key-7"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.request.ID, tc.request.IntentDigest, tc.request.ExpiresAt = id, "digest", expires
			subject, body := renderApprovalMail(t, tc.request)
			for _, want := range tc.want {
				if !strings.Contains(body, want) {
					t.Errorf("mail lacks %q:\n%s", want, body)
				}
			}
			if tc.subject != "" && subject != tc.subject {
				t.Errorf("subject = %q, want %q", subject, tc.subject)
			}
			for _, leak := range []string{"digest", "sha256", "abc"} {
				if strings.Contains(body, leak) {
					t.Errorf("mail carries %q:\n%s", leak, body)
				}
			}
		})
	}
}

func TestApprovalNoticeKeepsThePersonsReasonOnOneBoundedLine(t *testing.T) {
	reason := "first line\r\nBcc: attacker@example.test\x00\u202eevil " + strings.Repeat("long ", 200)
	detail := approvalNoticeDetail(projections.ApprovalRequested{
		ResourceKind: "pam", ResourceName: "ssh/h:user", Action: "activate", Requester: "bob", Reason: reason,
		ExpiresAt: time.Date(2026, 12, 21, 11, 30, 0, 0, time.UTC),
	})
	var reasonLines int
	for _, line := range strings.Split(detail, "\n") {
		if strings.HasPrefix(line, "Reason: ") {
			reasonLines++
			if n := len([]rune(line)); n > len("Reason: ")+noticeReasonRunes {
				t.Errorf("reason line has %d characters", n)
			}
		}
		if strings.HasPrefix(line, "Bcc:") {
			t.Errorf("a line of the reason became a line of the notice: %q", line)
		}
	}
	if reasonLines != 1 {
		t.Fatalf("reason lines = %d", reasonLines)
	}
	for _, r := range detail {
		if r != '\n' && (r < ' ' || r == 0x7f || r == '\u202e') {
			t.Fatalf("control character %U in notice", r)
		}
	}
}
