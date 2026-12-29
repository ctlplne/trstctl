// SPDX-License-Identifier: BUSL-1.1

package tlsprobe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// The upgrade dialogues of the mail protocols and LDAP. Each sends only the public request
// for TLS, never a user name or password, and reads no further than the answer to it, so the
// next bytes on the connection are the handshake's.

// The bounds of one unauthenticated peer's answer.
const (
	maxStartTLSLine  = 2048
	maxStartTLSLines = 100
)

// SMTPStartTLS asks an SMTP server for TLS (RFC 3207).
func SMTPStartTLS(ctx context.Context, conn net.Conn) error {
	return upgrade(ctx, conn, "smtp starttls", func() error {
		if err := smtpReply(conn, "220"); err != nil {
			return err
		}
		if err := send(conn, "EHLO trstctl.invalid\r\n"); err != nil {
			return err
		}
		if err := smtpReply(conn, "250"); err != nil {
			return err
		}
		if err := send(conn, "STARTTLS\r\n"); err != nil {
			return err
		}
		return smtpReply(conn, "220")
	})
}

// IMAPStartTLS asks an IMAP server for TLS (RFC 3501).
func IMAPStartTLS(ctx context.Context, conn net.Conn) error {
	return upgrade(ctx, conn, "imap starttls", func() error {
		greeting, err := readLine(conn)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(greeting, "* OK") {
			return errors.New("the server did not greet as IMAP")
		}
		if err := send(conn, "a1 STARTTLS\r\n"); err != nil {
			return err
		}
		for range maxStartTLSLines {
			line, err := readLine(conn)
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if strings.HasPrefix(strings.ToUpper(line), "A1 OK") {
					return nil
				}
				return errors.New("the server refused STARTTLS")
			}
		}
		return errors.New("the server's answer is too long")
	})
}

// POP3StartTLS asks a POP3 server for TLS (RFC 2595).
func POP3StartTLS(ctx context.Context, conn net.Conn) error {
	return upgrade(ctx, conn, "pop3 stls", func() error {
		for _, request := range []string{"", "STLS\r\n"} {
			if request != "" {
				if err := send(conn, request); err != nil {
					return err
				}
			}
			line, err := readLine(conn)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(line, "+OK") {
				return errors.New("the server refused STLS")
			}
		}
		return nil
	})
}

// ldapStartTLSRequest is the StartTLS extended operation (RFC 4511, section 4.14) with
// message ID 1.
var ldapStartTLSRequest = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, "1.3.6.1.4.1.1466.20037"...)

// LDAPStartTLS asks an LDAP server for TLS.
func LDAPStartTLS(ctx context.Context, conn net.Conn) error {
	return upgrade(ctx, conn, "ldap starttls", func() error {
		if _, err := conn.Write(ldapStartTLSRequest); err != nil {
			return err
		}
		tag, body, err := readBER(conn)
		if err != nil {
			return err
		}
		// messageID 1, then an ExtendedResponse whose first element is resultCode.
		if tag != 0x30 || len(body) < 5 || body[0] != 0x02 || body[1] != 1 || body[2] != 1 || body[3] != 0x78 {
			return errors.New("the server did not answer as LDAP")
		}
		response := body[4:]
		skip := 1
		if response[0]&0x80 != 0 {
			skip += int(response[0] & 0x7f)
		}
		if len(response) < skip+3 || response[skip] != 0x0a || response[skip+1] != 1 || response[skip+2] != 0 {
			return errors.New("the server refused StartTLS")
		}
		return nil
	})
}

func upgrade(ctx context.Context, conn net.Conn, name string, dialogue func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(DefaultTimeout)
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("%s: set deadline: %w", name, err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	if err := dialogue(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func send(conn net.Conn, line string) error {
	_, err := io.WriteString(conn, line)
	return err
}

// readLine reads one line a byte at a time, so that nothing after it is consumed.
func readLine(r io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for len(line) < maxStartTLSLine {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		line = append(line, b[0])
	}
	return "", errors.New("the server's answer is too long")
}

// smtpReply reads one reply, of one or several lines, and requires its code.
func smtpReply(r io.Reader, code string) error {
	for range maxStartTLSLines {
		line, err := readLine(r)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, code) {
			if len(line) >= 3 {
				return fmt.Errorf("the server answered %s, not %s", line[:3], code)
			}
			return errors.New("the server did not answer as SMTP")
		}
		if len(line) == 3 || line[3] != '-' {
			return nil
		}
	}
	return errors.New("the server's answer is too long")
}

// readBER reads one short BER element and returns its tag and contents.
func readBER(r io.Reader) (byte, []byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	size := int(head[1])
	if head[1]&0x80 != 0 {
		n := int(head[1] & 0x7f)
		if n < 1 || n > 4 {
			return 0, nil, errors.New("the server did not answer as LDAP")
		}
		var length [4]byte
		if _, err := io.ReadFull(r, length[:n]); err != nil {
			return 0, nil, err
		}
		size = 0
		for _, b := range length[:n] {
			size = size<<8 | int(b)
		}
	}
	if size < 0 || size > maxStartTLSLine {
		return 0, nil, errors.New("the server's answer is too long")
	}
	body := make([]byte, size)
	_, err := io.ReadFull(r, body)
	return head[0], body, err
}
