// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgproto3"
)

func TestPAMConsoleReadBudgetBoundsReplies(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	go func() { _, _ = io.WriteString(server, "abcdefgh") }()
	budget := newPAMConsoleReadBudget(client, 4)
	buf := make([]byte, 8)
	if n, err := budget.Read(buf); n != 4 || err != nil || string(buf[:n]) != "abcd" {
		t.Fatalf("first bounded read = (%d, %v, %q)", n, err, buf[:n])
	}
	if n, err := budget.Read(buf); n != 0 || !errors.Is(err, errPAMConsoleReadBudget) {
		t.Fatalf("read beyond budget = (%d, %v)", n, err)
	}
	budget.reset(4)
	if n, err := budget.Read(buf); n != 4 || err != nil || string(buf[:n]) != "efgh" {
		t.Fatalf("next bounded read = (%d, %v, %q)", n, err, buf[:n])
	}
}

func TestPAMConsoleReadBudgetBoundsNestedReplies(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	go func() { _, _ = io.WriteString(server, "*1000\r\n"+strings.Repeat("+item\r\n", 1000)) }()
	budget := newPAMConsoleReadBudget(client, 64)
	if _, err := readRESP(bufio.NewReader(budget), 0); !errors.Is(err, errPAMConsoleReadBudget) {
		t.Fatalf("nested reply budget = %v", err)
	}
}

func TestPAMConsolePostgresMessageSizeLimit(t *testing.T) {
	header := make([]byte, 5)
	header[0] = 'D'
	binary.BigEndian.PutUint32(header[1:], pamConsoleMaxReplyBytes+5)
	frontend := pgproto3.NewFrontend(bytes.NewReader(header), io.Discard)
	frontend.SetMaxBodyLen(pamConsoleMaxReplyBytes)
	_, err := frontend.Receive()
	var limitErr *pgproto3.ExceededMaxBodyLenErr
	if !errors.As(err, &limitErr) {
		t.Fatalf("PostgreSQL message body limit = %v, want configured limit error", err)
	}
}
