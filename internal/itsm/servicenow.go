// SPDX-License-Identifier: BUSL-1.1

package itsm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/oneline"
)

type serviceNowRow struct {
	SysID      string `json:"sys_id"`
	Number     string `json:"number"`
	State      string `json:"state"`
	CloseNotes string `json:"close_notes"`
	CreatedOn  string `json:"sys_created_on"`
}

const serviceNowFields = "sys_id,number,state,close_notes,sys_created_on"

func (r serviceNowRow) record() Record {
	created, _ := time.Parse(time.DateTime, r.CreatedOn)
	return Record{ID: r.SysID, Number: oneline.Text(r.Number, maxNumber), State: oneline.Text(r.State, maxState),
		CloseNotes: oneline.Text(r.CloseNotes, maxCloseNotes), CreatedAt: created,
		Done: r.State == ServiceNowResolved || r.State == serviceNowClosed}
}

// tableURL is the Table API address of the table, or of one record in it.
func (c Conn) tableURL(id string) string {
	target := strings.TrimRight(c.BaseURL, "/") + "/api/now/table/" + c.Table
	if id != "" {
		target += "/" + url.PathEscape(id)
	}
	return target
}

func (c Conn) openRecord(ctx context.Context, marker string, t Ticket) (Record, error) {
	correlation := t.Correlation
	if correlation == "" {
		correlation = marker
	}
	body := map[string]string{
		"short_description": t.Summary, "description": t.Description, "category": t.Category,
		"urgency": t.Urgency, "impact": t.Impact, "correlation_id": correlation, "correlation_display": marker,
	}
	for key, value := range t.Extra {
		body[key] = value
	}
	for key, value := range body {
		if value = strings.TrimSpace(value); value == "" {
			delete(body, key)
		} else {
			body[key] = value
		}
	}
	var raw []byte
	if err := c.call(ctx, http.MethodPost, c.tableURL(""), body, &raw); err != nil {
		return Record{}, err
	}
	// The ticket exists once the answer is 2xx; an answer without a usable ID is not
	// a reason to create it again.
	var answer struct {
		Result serviceNowRow `json:"result"`
	}
	_ = json.Unmarshal(raw, &answer)
	rec := answer.Result.record()
	if !ValidID(rec.ID) {
		rec = Record{}
	}
	return rec, nil
}

// queryRecords lists the records a query of constant or checked values selects.
func (c Conn) queryRecords(ctx context.Context, query string) ([]Record, error) {
	q := url.Values{}
	q.Set("sysparm_query", query)
	q.Set("sysparm_fields", serviceNowFields)
	q.Set("sysparm_limit", "20")
	var answer struct {
		Result []serviceNowRow `json:"result"`
	}
	if err := c.call(ctx, http.MethodGet, c.tableURL("")+"?"+q.Encode(), nil, &answer); err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(answer.Result))
	for _, row := range answer.Result {
		out = append(out, row.record())
	}
	return out, nil
}

// FindByCorrelation lists the ServiceNow records with exactly this correlation ID. A
// text that would join conditions is refused: it would reach other people's records.
func (c Conn) FindByCorrelation(ctx context.Context, correlation string) ([]Record, error) {
	if !SafeQueryValue(correlation) {
		return nil, errors.New("itsm: the correlation ID cannot be used in a ServiceNow query")
	}
	return c.queryRecords(ctx, "correlation_id="+correlation)
}

// SafeQueryValue reports whether text stays one value inside a ServiceNow query:
// "^" joins conditions there.
func SafeQueryValue(text string) bool {
	return text != "" && !strings.ContainsRune(text, '^') && strings.IndexFunc(text, isControl) < 0
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) }

func (c Conn) readRecord(ctx context.Context, id string) (Record, error) {
	var answer struct {
		Result serviceNowRow `json:"result"`
	}
	q := url.Values{}
	q.Set("sysparm_fields", serviceNowFields)
	if err := c.call(ctx, http.MethodGet, c.tableURL(id)+"?"+q.Encode(), nil, &answer); err != nil {
		return Record{}, err
	}
	if answer.Result.SysID != id {
		return Record{}, errors.New("itsm: ServiceNow answered with another record")
	}
	return answer.Result.record(), nil
}

var codeTag = regexp.MustCompile(`(?i)\[(/?code)\]`)

// PlainNotes breaks the tags between which ServiceNow shows a note as HTML. A note carries
// text that somebody else chose, such as the subject of a certificate on a scanned server.
func PlainNotes(text string) string { return codeTag.ReplaceAllString(text, "[ $1]") }

func (c Conn) resolveRecord(ctx context.Context, id, notes string) error {
	notes = PlainNotes(notes)
	return c.call(ctx, http.MethodPatch, c.tableURL(id),
		map[string]string{"state": ServiceNowResolved, "close_code": "Solved (Permanently)", "close_notes": notes}, nil)
}

func (c Conn) noteRecord(ctx context.Context, id, ref, text string) error {
	q := url.Values{}
	q.Set("sysparm_fields", "sys_id,work_notes")
	q.Set("sysparm_display_value", "true")
	var answer struct {
		Result struct {
			WorkNotes string `json:"work_notes"`
		} `json:"result"`
	}
	if err := c.call(ctx, http.MethodGet, c.tableURL(id)+"?"+q.Encode(), nil, &answer); err != nil {
		return err
	}
	if strings.Contains(answer.Result.WorkNotes, ref) {
		return nil
	}
	return c.call(ctx, http.MethodPatch, c.tableURL(id), map[string]string{"work_notes": PlainNotes(text)}, nil)
}
