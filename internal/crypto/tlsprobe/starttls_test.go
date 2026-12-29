// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// talk is a server's side of an upgrade dialogue: it says each reply after reading the
// request before it. The first reply is the greeting.
type talk []struct{ request, reply string }

var upgradeDialogues = map[string]struct {
	negotiate PreHandshake
	server    talk
}{
	"smtp": {SMTPStartTLS, talk{
		{"", "220-mail.example.test ESMTP\r\n220 ready\r\n"},
		{"EHLO trstctl.invalid\r\n", "250-mail.example.test\r\n250 STARTTLS\r\n"},
		{"STARTTLS\r\n", "220 2.0.0 Ready to start TLS\r\n"},
	}},
	"imap": {IMAPStartTLS, talk{
		{"", "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n"},
		{"a1 STARTTLS\r\n", "a1 OK Begin TLS negotiation now.\r\n"},
	}},
	"pop3": {POP3StartTLS, talk{
		{"", "+OK ready\r\n"},
		{"STLS\r\n", "+OK Begin TLS negotiation\r\n"},
	}},
	"ldap": {LDAPStartTLS, talk{
		{"", ""},
		{string(ldapStartTLSRequest), "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"},
	}},
}

// answer serves one connection with script and then leaves marker unread.
func answer(t *testing.T, script talk, marker string) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	go func() {
		for _, step := range script {
			got := make([]byte, len(step.request))
			if _, err := io.ReadFull(server, got); err != nil || string(got) != step.request {
				_ = server.Close()
				return
			}
			if step.reply != "" {
				if _, err := io.WriteString(server, step.reply); err != nil {
					return
				}
			}
		}
		_, _ = io.WriteString(server, marker)
	}()
	return client
}

func TestUpgradeDialoguesStopAtTheHandshake(t *testing.T) {
	for name, tc := range upgradeDialogues {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		conn := answer(t, tc.server, "handshake")
		if err := tc.negotiate(ctx, conn); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if left := make([]byte, len("handshake")); true {
			if _, err := io.ReadFull(conn, left); err != nil || string(left) != "handshake" {
				t.Errorf("%s: read past the answer: %q %v", name, left, err)
			}
		}
		cancel()
	}
}

func TestUpgradeDialoguesRefuseAnotherAnswer(t *testing.T) {
	for name, tc := range upgradeDialogues {
		refusal := append(talk(nil), tc.server...)
		last := len(refusal) - 1
		refusal[last].reply = map[string]string{
			"smtp": "454 TLS not available\r\n", "imap": "a1 NO not now\r\n", "pop3": "-ERR no\r\n",
			"ldap": "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00",
		}[name]
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if err := tc.negotiate(ctx, answer(t, refusal, "")); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: a refusal = %v", name, err)
		}
		cancel()
	}
}

// TestUpgradeStandInAgreesWithOpenSSL holds the stand-ins to a client that is not ours.
func TestUpgradeStandInAgreesWithOpenSSL(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not installed")
	}
	if os.Getenv("TRSTCTL_SKIP_OPENSSL") != "" {
		t.Skip("openssl checks are switched off")
	}
	for _, name := range []string{"smtp", "imap", "pop3", "ldap"} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hello := make(chan byte, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			serveDialogue(conn, name)
			first := make([]byte, 1)
			if _, err := io.ReadFull(conn, first); err == nil {
				hello <- first[0]
			}
		}()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		cmd := exec.CommandContext(ctx, openssl, "s_client", "-starttls", name, "-connect", listener.Addr().String()) // #nosec G204 -- fixed arguments against a loopback test listener (CWE-78)
		cmd.Stdin = strings.NewReader("")
		output, _ := cmd.CombinedOutput()
		select {
		case b := <-hello:
			if b != 0x16 {
				t.Errorf("%s: openssl sent %#x after the dialogue, not a TLS record", name, b)
			}
		default:
			t.Errorf("%s: openssl never started the handshake: %s", name, output)
		}
		cancel()
		_ = listener.Close()
	}
}

// serveDialogue answers a real client, whose own greeting words differ from ours.
func serveDialogue(conn net.Conn, name string) {
	replies := upgradeDialogues[name].server
	_, _ = io.WriteString(conn, replies[0].reply)
	for _, step := range replies[1:] {
		request := ""
		if name == "ldap" {
			tag, body, err := readBER(conn)
			if err != nil || tag != 0x30 || len(body) == 0 {
				return
			}
		} else {
			line, err := readLine(conn)
			if err != nil {
				return
			}
			request = line
		}
		reply := step.reply
		if name == "imap" {
			tag, command, _ := strings.Cut(request, " ")
			if !strings.EqualFold(command, "STARTTLS") {
				_, _ = io.WriteString(conn, "* CAPABILITY IMAP4rev1 STARTTLS\r\n"+tag+" OK done\r\n")
				if line, err := readLine(conn); err != nil {
					return
				} else {
					tag, _, _ = strings.Cut(line, " ")
				}
			}
			reply = tag + " OK Begin TLS negotiation now.\r\n"
		}
		_, _ = io.WriteString(conn, reply)
	}
}
