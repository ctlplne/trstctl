// SPDX-License-Identifier: BUSL-1.1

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
	"regexp"
	"slices"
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

// callError carries a status and an operator-safe explanation.
type callError struct {
	status int
	words  string
	// instance is true when every record would fail the same way, so that the
	// writing pauses instead of trying the next one.
	instance   bool
	retryAfter time.Duration
}

func (e *callError) Error() string { return e.words }

// An interrupted request, server error or unexpected success response
// could mean that the POST committed before the reply was lost.
func (e *callError) refusedCreate() bool {
	switch e.status {
	case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return true
	}
	return false
}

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

// call decodes the result of a single request. A missing or null result must
// never look like a successful empty search, which could authorize a create.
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
	var envelope struct {
		Result json.RawMessage `json:"result"`
		Status string          `json:"status"`
		Error  *struct{}       `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return &callError{status: response.StatusCode, words: "ServiceNow's answer is not the JSON that its API documents. Is the instance asleep or behind a sign-in page?", instance: true}
	}
	if envelope.Error != nil || (envelope.Status != "" && !strings.EqualFold(envelope.Status, "success")) {
		return &callError{status: response.StatusCode, words: "ServiceNow reported a failure. Check the integration account and the instance log."}
	}
	if len(envelope.Result) == 0 || bytes.Equal(envelope.Result, []byte("null")) || json.Unmarshal(envelope.Result, out) != nil {
		return &callError{status: response.StatusCode, words: "ServiceNow returned no usable result. Check the API and integration user's access.", instance: true}
	}
	if rows, ok := out.(*tableSearchResults); ok {
		return completeTablePage(response.Header, len(*rows))
	}
	return nil
}

// Only Table list lookups request X-Total-Count. Record reads, writes and
// CMDB Instance relationship details have different response contracts.
// ServiceNow Brazil, Table API GET, tables 8 and 11.
// https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html
type tableSearchResults []map[string]any

// A Table API limit applies before access checks. Even an empty page can
// hide a matching CI. Never follow a Link with the integration credential.
var nextPage = regexp.MustCompile(`(?i);\s*rel\s*=\s*(?:"(?:[^"]*\s)?next(?:\s[^"]*)?"|next\s*(?:[,;]|$))`)

func completeTablePage(header http.Header, visible int) error {
	for _, link := range header.Values("Link") {
		if nextPage.MatchString(link) {
			return &callError{words: "ServiceNow reports another page of matches. Check for duplicate records and verify the integration user's read access."}
		}
	}
	counts := header.Values("X-Total-Count")
	if len(counts) != 1 || strings.TrimSpace(counts[0]) == "" {
		return &callError{instance: true, words: "ServiceNow Table API searches need one X-Total-Count header. Check that the instance and any proxy return the count."}
	}
	count, err := strconv.Atoi(strings.TrimSpace(counts[0]))
	if err != nil || count != visible {
		return &callError{words: "The ServiceNow result count does not match the visible records. Check the integration user's access to all matching records."}
	}
	return nil
}

// Upstream errors can repeat headers, credentials and record data. Preserve
// known refusal categories, never the free-form text in a durable event.
func (c *client) failure(response *http.Response, raw []byte) error {
	var body struct {
		Error struct {
			Message string `json:"message"`
			Detail  string `json:"detail"`
		} `json:"error"`
	}
	_ = json.Unmarshal(raw, &body)
	said := http.StatusText(response.StatusCode)
	switch {
	case response.StatusCode == http.StatusUnauthorized:
		said = "User Not Authenticated. Check the integration account and its credential."
	case response.StatusCode == http.StatusTooManyRequests:
		said = "Rate limit exceeded. Check the instance's request limit."
	case response.StatusCode == http.StatusForbidden && body.Error.Message == "Operation Failed" && strings.HasPrefix(body.Error.Detail, "ACL Exception"):
		said = "Operation Failed: ACL Exception. Check the integration account's access to the table and fields."
	case said == "":
		said = "Check the ServiceNow instance log."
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
	if seconds, err := strconv.ParseInt(h.Get("Retry-After"), 10, 64); err == nil && seconds > 0 {
		return time.Duration(min(seconds, int64((24*time.Hour)/time.Second))) * time.Second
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

// An ACL or the class dictionary can omit a requested column. Only an
// explicit empty string means a field is available to fill. Never let
// display cleanup turn an unreadable value into an empty one or a new key.
func (c *client) record(raw map[string]any, fields []string) (map[string]string, error) {
	row := flatten(raw)
	fingerprint := c.settings.fingerprintColumn()
	for _, field := range fields {
		value := raw[field]
		if ref, ok := value.(map[string]any); ok {
			value = ref["value"]
		}
		exact := field == "sys_id" || field == "sys_class_name" || field == correlationField || field == "fingerprint" || field == fingerprint
		switch v := value.(type) {
		case string:
			if v != row[field] && (row[field] == "" || exact) {
				return nil, &callError{words: "ServiceNow returned an ambiguous value for " + field + ". Check the class and the record."}
			}
		case float64, bool:
			// Other fields, such as key size, can be JSON primitives.
			if exact {
				return nil, &callError{words: "ServiceNow returned a non-text " + field + ". Check the class and the field mapping."}
			}
		default:
			return nil, &callError{words: "ServiceNow did not return a readable " + field + " column. Check the class, field mapping and read permissions."}
		}
		if field == "sys_class_name" && row[field] != c.settings.Class {
			return nil, &callError{words: "ServiceNow returned a record from a different class. Check the configured table."}
		}
	}
	return row, nil
}

func recordQuery(fields []string) url.Values {
	q := url.Values{}
	q.Set("sysparm_fields", strings.Join(fields, ","))
	q.Set("sysparm_display_value", "false")
	q.Set("sysparm_exclude_reference_link", "true")
	return q
}

// find supports the equality and IN filters used by reconciliation. ServiceNow
// can ignore invalid conditions. Check the returned key before adopting a record.
func (c *client) find(ctx context.Context, query string, fields []string, limit int) ([]map[string]string, error) {
	column, value, equals := strings.Cut(query, "=")
	if !equals {
		var ok bool
		column, value, ok = strings.Cut(query, "IN")
		if !ok {
			return nil, &callError{words: "Unsupported ServiceNow lookup."}
		}
	}
	if !slices.Contains(fields, column) {
		fields = slices.Concat(fields, []string{column})
	}
	q := recordQuery(fields)
	q.Set("sysparm_query", query)
	q.Set("sysparm_limit", strconv.Itoa(limit))
	q.Set("sysparm_no_count", "false")
	q.Set("sysparm_suppress_pagination_header", "false")
	var result tableSearchResults
	if err := c.call(ctx, http.MethodGet, "/api/now/table/"+c.settings.Class, q, nil, &result); err != nil {
		return nil, err
	}
	keys := []string{value}
	if !equals {
		keys = strings.Split(value, ",")
	}
	records := make([]map[string]string, 0, len(result))
	for _, r := range result {
		row, err := c.record(r, fields)
		if err != nil {
			return nil, err
		}
		if row["sys_id"] == "" || !slices.Contains(keys, row[column]) || row[column] == "" {
			return nil, &callError{words: "ServiceNow returned a record outside the requested lookup. Check the filter column and read access."}
		}
		records = append(records, row)
	}
	return records, nil
}

// get reads one record. found is false for a record that was deleted or that
// the user may not read; ServiceNow answers 404 for both.
func (c *client) get(ctx context.Context, sysID string, fields []string) (map[string]string, bool, error) {
	var out map[string]any
	err := c.call(ctx, http.MethodGet, "/api/now/table/"+c.settings.Class+"/"+sysID, recordQuery(fields), nil, &out)
	if ce, ok := err.(*callError); ok && ce.status == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	record, err := c.record(out, fields)
	if err != nil {
		return nil, false, err
	}
	if record["sys_id"] != sysID {
		return nil, false, &callError{words: "ServiceNow answered with another record than the one asked for."}
	}
	return record, true, nil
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
	// Table records can themselves have an ordinary text column named
	// attributes. Only inspect the identifier in the configured envelope.
	var record map[string]any
	if err := c.call(ctx, method, path, nil, body, &record); err != nil {
		return "", err
	}
	id, _ := record["sys_id"].(string)
	if c.settings.API == APIInstance {
		fields, _ := record["attributes"].(map[string]any)
		id = text(fields["sys_id"])
	}
	if !sysIDValue.MatchString(id) || (sysID != "" && id != sysID) {
		return "", &callError{words: "ServiceNow accepted the write but did not identify the expected record. Check the record and read permissions."}
	}
	return id, nil
}

// hasRelation reads the addressed CI, separately from the write. Missing
// relationship data does not mean that a new relationship is safe to create.
func (c *client) hasRelation(ctx context.Context, sysID, target string) (bool, error) {
	var current struct {
		Attributes struct {
			SysID string `json:"sys_id"`
		} `json:"attributes"`
		Outbound []struct {
			Type   any `json:"type"`
			Target any `json:"target"`
		} `json:"outbound_relations"`
	}
	path := "/api/now/cmdb/instance/" + c.settings.Class + "/" + sysID
	if err := c.call(ctx, http.MethodGet, path, nil, nil, &current); err != nil {
		return false, err
	}
	if current.Attributes.SysID != sysID || current.Outbound == nil {
		return false, &callError{words: "ServiceNow did not return the requested CI and its outbound relationships. Check read access."}
	}
	found := false
	for _, r := range current.Outbound {
		kind, to := text(r.Type), text(r.Target)
		if !sysIDValue.MatchString(kind) || !sysIDValue.MatchString(to) {
			return false, &callError{words: "A ServiceNow relationship has no readable type or target. Check read access before retrying."}
		}
		if kind == c.settings.RelationType && to == target {
			if found {
				return false, &callError{words: "ServiceNow has duplicate replacement relationships. Resolve the duplicates before retrying."}
			}
			found = true
		}
	}
	return found, nil
}

// relate checks before writing so a lost reply can be retried safely. Only
// a separate GET showing exactly one matching relationship confirms success.
func (c *client) relate(ctx context.Context, sysID, target string, write func(func() error) error) error {
	if found, err := c.hasRelation(ctx, sysID, target); err != nil || found {
		return err
	}
	path := "/api/now/cmdb/instance/" + c.settings.Class + "/" + sysID + "/relation"
	var reply map[string]any
	if err := write(func() error {
		return c.call(ctx, http.MethodPost, path, nil, map[string]any{
			"outbound_relations": []map[string]string{{"type": c.settings.RelationType, "target": target}},
			"source":             c.settings.Source,
		}, &reply)
	}); err != nil {
		return err
	}
	found, err := c.hasRelation(ctx, sysID, target)
	if err != nil {
		return err
	}
	if !found {
		return &callError{words: "ServiceNow accepted the relationship but it is missing on readback. Check the relationship type, target and permissions."}
	}
	return nil
}
