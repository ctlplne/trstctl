// SPDX-License-Identifier: LicenseRef-trstctl-EE

package cmdbsync

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The calls follow ServiceNow's public documentation of the Table API
// (/api/now/table), the CMDB Instance API (/api/now/cmdb/instance) and inbound
// REST API rate limiting.

const maxResponseBytes = 1 << 20

// callError is a call that did not succeed, in ServiceNow's words.
type callError struct {
	status int
	words  string
	// instance is true when every record would fail the same way, so that the
	// writing pauses instead of trying the next one.
	instance   bool
	retryAfter time.Duration
}

func (e *callError) Error() string { return e.words }

type client struct {
	http       *http.Client
	settings   Settings
	credential []byte
	now        func() time.Time
}

func (c *client) authorize(req *http.Request) {
	switch c.settings.Auth {
	case AuthAPIKey:
		req.Header.Set("x-sn-apikey", string(c.credential))
	case AuthBearer:
		req.Header.Set("Authorization", "Bearer "+string(c.credential))
	default:
		pair := append([]byte(c.settings.Username+":"), c.credential...)
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(pair))
		clear(pair)
	}
}

// call sends one request. A nil out ignores the answer's body.
func (c *client) call(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(encoded)
	}
	target := c.settings.URL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return &callError{words: "The address of the instance cannot be used.", instance: true}
	}
	c.authorize(req)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	// #nosec G704 -- the administrator's registered instance, through the outbound guard and bound to its origin (CWE-918).
	response, err := c.http.Do(req)
	if err != nil {
		return &callError{words: "ServiceNow did not answer. Check that the instance is up and that trstctl can reach its address.", instance: true}
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil || len(raw) > maxResponseBytes {
		return &callError{status: response.StatusCode, words: "ServiceNow's answer broke off or is too large.", instance: true}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return c.failure(response, raw)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return &callError{status: response.StatusCode, words: "ServiceNow's answer is not the JSON that its API documents. Is the instance asleep or behind a sign-in page?", instance: true}
	}
	return nil
}

// failure turns an error answer into ServiceNow's own words.
func (c *client) failure(response *http.Response, raw []byte) error {
	var body struct {
		Error struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	said := bounded(strings.Trim(body.Error.Message+": "+body.Error.Detail, ": "), saidLimit)
	if said == "" {
		said = http.StatusText(response.StatusCode)
	}
	e := &callError{status: response.StatusCode, words: fmt.Sprintf("ServiceNow answered %d: %s", response.StatusCode, said)}
	switch {
	case response.StatusCode == http.StatusTooManyRequests:
		e.instance = true
		e.retryAfter = c.wait(response.Header)
	case response.StatusCode == http.StatusUnauthorized, response.StatusCode >= 500, response.StatusCode >= 300 && response.StatusCode < 400:
		e.instance = true
		e.retryAfter = c.wait(response.Header)
	}
	return e
}

// wait is how long the instance asks to be left alone.
func (c *client) wait(h http.Header) time.Duration {
	if seconds, err := strconv.Atoi(h.Get("Retry-After")); err == nil && seconds > 0 {
		return min(time.Duration(seconds)*time.Second, 24*time.Hour)
	}
	if reset, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
		if d := time.Unix(reset, 0).Sub(c.now()); d > 0 {
			return min(d, 24*time.Hour)
		}
	}
	return 0
}

// text reads one field of a record: a string, or a reference's value.
func text(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case map[string]any:
		return text(t["value"])
	}
	return ""
}

// What ServiceNow sends goes into events, notifications and pages: it is one line of a
// bounded length, and an ID that is none is none.
const (
	saidLimit  = 500
	valueLimit = 1000
)

func bounded(value string, limit int) string {
	value = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(value, ""), func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	}), " ")
	if utf8.RuneCountInString(value) > limit {
		value = string([]rune(value)[:limit]) + "…"
	}
	return value
}

func flatten(in map[string]any) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = bounded(text(v), valueLimit)
	}
	if !sysIDValue.MatchString(out["sys_id"]) {
		out["sys_id"] = ""
	}
	return out
}

func recordQuery(fields []string) url.Values {
	q := url.Values{}
	q.Set("sysparm_fields", strings.Join(fields, ","))
	q.Set("sysparm_display_value", "false")
	q.Set("sysparm_exclude_reference_link", "true")
	return q
}

// find returns the records that match an encoded query.
func (c *client) find(ctx context.Context, query string, fields []string, limit int) ([]map[string]string, error) {
	q := recordQuery(fields)
	q.Set("sysparm_query", query)
	q.Set("sysparm_limit", strconv.Itoa(limit))
	var out struct {
		Result []map[string]any `json:"result"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/now/table/"+c.settings.Class, q, nil, &out); err != nil {
		return nil, err
	}
	records := make([]map[string]string, 0, len(out.Result))
	for _, r := range out.Result {
		records = append(records, flatten(r))
	}
	return records, nil
}

// get reads one record. found is false for a record that was deleted or that
// the user may not read; ServiceNow answers 404 for both.
func (c *client) get(ctx context.Context, sysID string, fields []string) (map[string]string, bool, error) {
	var out struct {
		Result map[string]any `json:"result"`
	}
	err := c.call(ctx, http.MethodGet, "/api/now/table/"+c.settings.Class+"/"+sysID, recordQuery(fields), nil, &out)
	if ce, ok := err.(*callError); ok && ce.status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	record := flatten(out.Result)
	if record["sys_id"] != sysID {
		return nil, false, &callError{words: "ServiceNow answered with another record than the one asked for."}
	}
	return record, true, nil
}

type written struct {
	Result struct {
		SysID      string         `json:"sys_id"`
		Attributes map[string]any `json:"attributes"`
	} `json:"result"`
	Status string `json:"status"`
	Error  struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
	} `json:"error"`
}

// write sends the values. An empty sysID creates a record and returns its ID.
func (c *client) write(ctx context.Context, sysID string, values map[string]string) (string, error) {
	method, path := http.MethodPost, "/api/now/table/"+c.settings.Class
	var body any = values
	if c.settings.API == APIInstance {
		path = "/api/now/cmdb/instance/" + c.settings.Class
		body = map[string]any{"attributes": values, "source": c.settings.Source}
	}
	if sysID != "" {
		method, path = http.MethodPatch, path+"/"+sysID
	}
	var out written
	if err := c.call(ctx, method, path, nil, body, &out); err != nil {
		return "", err
	}
	if out.Status == "failure" {
		return "", &callError{words: "ServiceNow refused: " + bounded(strings.Trim(out.Error.Message+": "+out.Error.Detail, ": "), saidLimit)}
	}
	id := out.Result.SysID
	if c.settings.API == APIInstance {
		id = text(out.Result.Attributes["sys_id"])
	}
	if sysID == "" && !sysIDValue.MatchString(id) {
		return "", &callError{words: "ServiceNow accepted the record but its answer names no sys_id."}
	}
	if sysID != "" {
		id = sysID
	}
	return id, nil
}

// relate joins the record to the one it replaces, once.
func (c *client) relate(ctx context.Context, sysID, target string) error {
	path := "/api/now/cmdb/instance/" + c.settings.Class + "/" + sysID
	var current struct {
		Result struct {
			Outbound []struct {
				Type   any `json:"type"`
				Target any `json:"target"`
			} `json:"outbound_relations"`
		} `json:"result"`
	}
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &current); err != nil {
		return err
	}
	for _, r := range current.Result.Outbound {
		if text(r.Type) == c.settings.RelationType && text(r.Target) == target {
			return nil
		}
	}
	return c.call(ctx, http.MethodPost, path+"/relation", nil, map[string]any{
		"outbound_relations": []map[string]string{{"type": c.settings.RelationType, "target": target}},
		"source":             c.settings.Source,
	}, nil)
}
