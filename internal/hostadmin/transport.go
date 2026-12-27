// SPDX-License-Identifier: BUSL-1.1

// Package hostadmin carries one host administration command per authenticated
// Unix connection. Credentials travel as length-delimited bytes after the public
// reply header. The client never reconnects after sending a command.
package hostadmin

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	LocalReset         = "local-signin.reset"
	LocalEnable        = "local-signin.enable"
	TokenCreate        = "token.create"
	ClaimedTokenCreate = "token.create-claimed"
	// The two operations for a key for an assistant are operations of their own, so that a
	// running service that does not know assistant keys refuses them and never makes an
	// access key instead.
	AssistantKeyCreate        = "token.create-assistant"
	ClaimedAssistantKeyCreate = "token.create-assistant-claimed"

	wireVersion      = 1
	maxHeader        = 8192
	maxSecret        = 8192
	operationTimeout = 45 * time.Second
)

// Request contains non-secret inputs only. The service applies the same command
// validation and audit actor rules as it does for a stopped installation.
type Request struct {
	IdempotencyKey string        `json:"idempotency_key"`
	Operation      string        `json:"operation"`
	Username       string        `json:"username,omitempty"`
	TenantID       string        `json:"tenant_id,omitempty"`
	TenantName     string        `json:"tenant_name,omitempty"`
	Subject        string        `json:"subject,omitempty"`
	Scopes         []string      `json:"scopes,omitempty"`
	ExpiresIn      time.Duration `json:"expires_in,omitempty"`
	// AuthorityID and ProfileName limit a new token to one certificate authority and one rule.
	AuthorityID string `json:"authority_id,omitempty"`
	ProfileName string `json:"profile_name,omitempty"`
	// OwnerID names who answers for an assistant key.
	OwnerID string `json:"owner_id,omitempty"`
	// AllowUnassignedNames registers a second tenant although the first one's
	// certificates from the built-in issuing CA then no longer renew.
	AllowUnassignedNames bool `json:"allow_unassigned_names,omitempty"`
	// HostUser and HostName are the operating-system user and the host of the command, which a
	// token made by the command records.
	HostUser string `json:"host_user,omitempty"`
	HostName string `json:"host_name,omitempty"`
	// Reason says why a provider runs the command; a customer of a provider reads it.
	Reason string `json:"reason,omitempty"`
}

type Metadata struct {
	TenantID    string    `json:"tenant_id,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

type requestFrame struct {
	Version int `json:"version"`
	Request
}
type replyFrame struct {
	Version int `json:"version"`
	Metadata
	Size  int    `json:"size"`
	Error string `json:"error,omitempty"`
}

type Handler func(context.Context, Request) (Metadata, []byte, error)

func writeHeader(w io.Writer, value any) error {
	body, err := json.Marshal(value)
	if err != nil {
		return err
	}
	n := len(body)
	if n < 1 || n > maxHeader {
		return errors.New("host admin header exceeds limit")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(n))
	if _, err = w.Write(size[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

func readHeader(r io.Reader, value any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxHeader {
		return errors.New("invalid host admin header length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, value)
}

// Call reports available=false only when no service endpoint exists. Once a
// socket is present, any protocol, custody or delivery error remains terminal.
// consume borrows locked secret bytes until it returns.
func Call(ctx context.Context, path string, req Request, consume func(Metadata, []byte) error) (available bool, err error) {
	if path == "" {
		return false, nil
	}
	if err := checkSocket(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return true, err
	}
	dial := net.Dialer{Timeout: 3 * time.Second}
	c, err := dial.DialContext(ctx, "unix", path)
	if err != nil {
		if stoppedAfterRefusal(path, err) {
			return false, nil
		}
		return true, fmt.Errorf("host admin connect: %w", err)
	}
	defer func() { _ = c.Close() }()
	if !sameUser(c) {
		return true, errors.New("host admin service peer identity could not be verified")
	}
	if err = c.SetDeadline(time.Now().Add(operationTimeout)); err != nil {
		return true, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if err = writeHeader(c, requestFrame{Version: wireVersion, Request: req}); err != nil {
		return true, err
	}
	var result replyFrame
	if err = readHeader(c, &result); err != nil {
		return true, fmt.Errorf("host admin reply unavailable; check the audit before repeating the command: %w", err)
	}
	if result.Version != wireVersion || result.Size < 0 || result.Size > maxSecret {
		return true, errors.New("invalid host admin reply")
	}
	if result.Error != "" {
		return true, errors.New(result.Error)
	}
	if result.Size == 0 {
		return true, consume(result.Metadata, nil)
	}
	buf, err := secret.NewProtected(result.Size)
	if err != nil {
		return true, err
	}
	defer buf.Destroy()
	err = buf.Use(func(b []byte) error {
		if _, err := io.ReadFull(c, b); err != nil {
			return err
		}
		return consume(result.Metadata, b)
	})
	return true, err
}

func serveConnection(ctx context.Context, c net.Conn, handler Handler) {
	defer func() { _ = c.Close() }()
	if !sameUser(c) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	if err := c.SetDeadline(time.Now().Add(operationTimeout)); err != nil {
		return
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var req requestFrame
	if err := readHeader(c, &req); err != nil || req.Version != wireVersion {
		return
	}
	meta, data, err := handler(ctx, req.Request)
	defer secret.Wipe(data)
	result := replyFrame{Version: wireVersion, Metadata: meta, Size: len(data)}
	if err != nil {
		result = replyFrame{Version: wireVersion, Error: err.Error()}
	} else if len(data) > maxSecret {
		result = replyFrame{Version: wireVersion, Error: "host admin result exceeded its maximum length"}
	}
	if err := writeHeader(c, result); err != nil || result.Error != "" {
		return
	}
	if len(data) > 0 {
		_, _ = c.Write(data)
	}
}
