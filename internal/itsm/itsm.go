// SPDX-License-Identifier: BUSL-1.1

// Package itsm is the ticket client of ServiceNow (Table API) and Jira Cloud
// (REST 3): open one ticket, find it again by its marker, read its state, add
// a note, and end it. Every write is made so that it can be repeated: the
// caller looks for the marker before it creates, and ending a ticket that has
// ended already changes nothing.
package itsm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secrettext"
)

// The ticket systems.
const (
	ServiceNow = "servicenow"
	Jira       = "jira"
)

// ServiceNow's incident states Resolved and Closed, and the state the close sets.
const (
	ServiceNowResolved = "6"
	serviceNowClosed   = "7"
)

// maxAnswer bounds one answer that is read.
const maxAnswer = 1 << 20

// What is kept of an answer goes into events that stay for good and to every reader of the
// list, so each value is one short line without characters that hide or reorder others.
const (
	maxNumber     = 64
	maxState      = 120
	maxCloseNotes = 2000
)

// Doer is the HTTP client, which the caller has guarded against forbidden addresses.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Conn is one ticket system as the caller may reach it for one piece of work. The caller
// owns Credential and wipes it afterwards.
type Conn struct {
	System string
	// BaseURL is the instance or site, without the API path.
	BaseURL string
	// Table is the ServiceNow table; Project and IssueType say where a Jira issue goes.
	Table     string
	Project   string
	IssueType string
	// Credential is a bearer token, or "user:password" (a Jira Cloud email and API
	// token) for basic authentication.
	Credential []byte
	Client     Doer
	// IdempotencyKey names the delivery to a receiver that keeps such keys.
	IdempotencyKey string
	// Header holds further request headers.
	Header map[string]string
}

// Ticket is what a new ticket says.
type Ticket struct {
	Summary     string
	Description string
	Category    string
	Urgency     string
	Impact      string
	// Correlation is ServiceNow's correlation_id; empty uses the marker.
	Correlation string
	// Extra are further ServiceNow fields, such as the columns a site added.
	Extra map[string]string
}

// Record is a ticket as the system answers it.
type Record struct {
	// ID is the system's own identifier: ServiceNow's sys_id, Jira's issue ID.
	ID     string
	Number string
	State  string
	// Done says that the ticket has ended.
	Done       bool
	CloseNotes string
	CreatedAt  time.Time
}

// StatusError is an answer outside 2xx.
type StatusError struct {
	System     string
	Status     int
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("%s answered HTTP %d", e.System, e.Status)
}

// ErrNoDoneTransition means that no transition of the issue leads to an end.
var ErrNoDoneTransition = errors.New("itsm: the issue has no transition with the wanted name that can be used now")

// Marker is the text that names one ticket in the system, so that a create whose
// answer was lost is found again. It holds only letters, digits and hyphens.
func Marker(tenantID, ticketID string) string {
	return "trstctl-" + crypto.SHA256Hex([]byte(tenantID + "\x00" + ticketID))[:24]
}

var recordID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether id can name a record in a request path.
func ValidID(id string) bool { return recordID.MatchString(id) }

// Open creates the ticket and returns what the system answered. An answer without a
// usable ID gives an empty Record.ID.
func (c Conn) Open(ctx context.Context, marker string, t Ticket) (Record, error) {
	if c.System == Jira {
		return c.openIssue(ctx, marker, t)
	}
	return c.openRecord(ctx, marker, t)
}

// Find returns the ticket that carries the marker.
func (c Conn) Find(ctx context.Context, marker string) (Record, bool, error) {
	var rows []Record
	var err error
	if c.System == Jira {
		rows, err = c.findIssues(ctx, marker)
	} else {
		rows, err = c.queryRecords(ctx, "correlation_display="+marker)
	}
	if err != nil || len(rows) == 0 || !ValidID(rows[0].ID) {
		return Record{}, false, err
	}
	return rows[0], true, nil
}

// Read returns the ticket as it is now.
func (c Conn) Read(ctx context.Context, id string) (Record, error) {
	if !ValidID(id) {
		return Record{}, errors.New("itsm: the ticket ID cannot be used")
	}
	if c.System == Jira {
		return c.readIssue(ctx, id)
	}
	return c.readRecord(ctx, id)
}

// Note adds text to the ticket once: ref names the note, and a ticket that
// already holds it is left alone.
func (c Conn) Note(ctx context.Context, id, ref, text string) error {
	if !ValidID(id) {
		return errors.New("itsm: the ticket ID cannot be used")
	}
	text = strings.TrimSpace(text) + "\n[trstctl " + ref + "]"
	if c.System == Jira {
		return c.commentIssue(ctx, id, ref, text)
	}
	return c.noteRecord(ctx, id, ref, text)
}

// Close ends the ticket with the notes. A ticket that has ended already, by anybody,
// is left alone. transition names the Jira transition; empty takes the one that
// ends the issue.
func (c Conn) Close(ctx context.Context, id, notes, transition string) (Record, error) {
	rec, err := c.Read(ctx, id)
	if err != nil || rec.Done {
		return rec, err
	}
	if c.System == Jira {
		err = c.endIssue(ctx, id, notes, transition)
	} else {
		err = c.resolveRecord(ctx, id, notes)
	}
	if err != nil {
		return rec, err
	}
	return c.Read(ctx, id)
}

// call sends one request. A nil out drops the answer.
func (c Conn) call(ctx context.Context, method, target string, in, out any) error {
	var body io.Reader
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return err
		}
		body = bytes.NewReader(payload)
	}
	defer secret.Wipe(payload)
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return errors.New("itsm: the address cannot be used")
	}
	c.authorize(req)
	for key, value := range c.Header {
		req.Header.Set(key, value)
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.IdempotencyKey != "" {
		req.Header.Set("Idempotency-Key", c.IdempotencyKey)
		req.Header.Set("X-Trstctl-Idempotency-Key", c.IdempotencyKey)
	}
	resp, err := c.Client.Do(req) // #nosec G704 -- the operator's or tenant's configured ticket system, through the egress-guarded client (CWE-918)
	if err != nil {
		return fmt.Errorf("%s request failed: %w", c.System, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_ = secret.DrainBounded(resp.Body, 4096)
		return &StatusError{System: c.System, Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"))}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return fmt.Errorf("%s answer could not be read: %w", c.System, err)
	}
	if out == nil {
		return nil
	}
	if whole, ok := out.(*[]byte); ok {
		*whole = raw
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s answer is not the expected JSON", c.System)
	}
	return nil
}

func (c Conn) authorize(req *http.Request) {
	if !bytes.ContainsRune(c.Credential, ':') {
		req.Header.Set("Authorization", secrettext.Prefixed("Bearer ", c.Credential))
		return
	}
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(c.Credential)))
	defer secret.Wipe(encoded)
	base64.StdEncoding.Encode(encoded, c.Credential)
	req.Header.Set("Authorization", secrettext.Prefixed("Basic ", encoded))
}

func retryAfter(header string) time.Duration {
	if seconds, err := strconv.Atoi(strings.TrimSpace(header)); err == nil && seconds > 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(header); err == nil && time.Until(at) > 0 {
		return time.Until(at)
	}
	return 0
}
