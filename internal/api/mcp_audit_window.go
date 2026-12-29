// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/eventledger"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/projections"
)

const mcpAuditPageSize = "50"

func mcpAuditSelectors(req mcpCallRequest) error {
	for key, val := range req.Query {
		val = strings.TrimSpace(val)
		if val == "" {
			return errStatus(http.StatusBadRequest, "omit unused audit filters instead of sending blank values")
		}
		switch key {
		case "limit":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 100 {
				return errStatus(http.StatusBadRequest, "use an audit limit between 1 and 100")
			}
		case "cursor":
			if n, err := strconv.ParseUint(val, 10, 64); err != nil || n == 0 || req.Query["as_of"] != "" || req.Query["window"] == "earliest" {
				return errStatus(http.StatusBadRequest, "pass query.cursor as next_cursor gave it, without as_of or window=earliest")
			}
		case "as_of":
			n, err := strconv.ParseUint(val, 10, 64)
			if err != nil || n == 0 {
				return errStatus(http.StatusBadRequest, "as_of must be a positive audit sequence")
			}
		case "type":
			for _, typ := range strings.Split(val, ",") {
				if strings.TrimSpace(typ) == "" {
					return errStatus(http.StatusBadRequest, "supply nonempty event types")
				}
			}
		}
	}
	return nil
}

// mcpAuditDefaults reads the newest events unless the caller asks for the earliest, and
// turns the cursor of an earlier answer into the window before it.
func mcpAuditDefaults(tool string, query map[string]string) {
	if tool != "rest_search_audit" {
		return
	}
	if cursor := query["cursor"]; cursor != "" {
		query["as_of"] = cursor
		delete(query, "cursor")
	}
	if query["window"] == "" {
		query["window"] = "latest"
	}
	mcpAuditTypes(tool, query)
}

// mcpAuditTypes widens a question about secret reads to the event that records them: a
// name a model guesses must not answer "nobody".
func mcpAuditTypes(tool string, query map[string]string) {
	if tool != "rest_search_audit" || query["type"] == "" {
		return
	}
	types := strings.Split(query["type"], ",")
	if slices.Contains(types, "secret.read") && !slices.Contains(types, projections.EventSecretReadRecorded) {
		query["type"] += "," + projections.EventSecretReadRecorded
	}
}

// mcpAuditEvent is one event of the audit route's answer, as far as the assistant
// reads it. The route has already applied the caller's permissions and the privacy
// filter on actors.
type mcpAuditEvent struct {
	Sequence uint64    `json:"sequence"`
	Type     string    `json:"type"`
	Time     time.Time `json:"time"`
	Actor    *struct {
		Subject string   `json:"subject"`
		Roles   []string `json:"roles"`
	} `json:"actor"`
	Data json.RawMessage `json:"data"`
}

type mcpAuditPage struct {
	Count  *int            `json:"count"`
	Events []mcpAuditEvent `json:"events"`
}

// An event type is a dotted name the server gave the event. One that is not in the
// ledger is still one of trstctl's own words when it has that shape.
var mcpEventTypeName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`)

// mcpAuditObjectKeys are the fields of an event's data that name the object it is
// about, in the order they are tried. An event about an object itself carries its id, and
// often its owner's: the owner is the object only when nothing else is.
var mcpAuditObjectKeys = []string{"identity_id", "certificate_id", "target_id", "request_id", "agent_id", "id", "owner_id"}

// mcpAuditAttributes states one event: when, which type, who acted, which object it
// is about, and how it ended when trstctl itself wrote the outcome. Actor names and
// a reason are quoted values. Free text in the event's data is not returned.
func mcpAuditAttributes(row mcpAuditEvent) map[string]string {
	eventType := "uncatalogued"
	if mcpEventTypeName.MatchString(row.Type) && len(row.Type) <= 80 {
		eventType = row.Type
	}
	attrs := map[string]string{
		"sequence": strconv.FormatUint(row.Sequence, 10), "event_type": eventType,
		"time": row.Time.UTC().Format(time.RFC3339Nano), "cataloged": strconv.FormatBool(eventledger.HasEventType(row.Type)),
	}
	var quoted []string
	if row.Actor != nil && strings.TrimSpace(row.Actor.Subject) != "" {
		attrs["actor"] = mcpQuoted(row.Actor.Subject)
		quoted = append(quoted, "actor")
		if len(row.Actor.Roles) > 0 {
			attrs["actor_roles"] = mcpQuotedList(row.Actor.Roles)
			quoted = append(quoted, "actor_roles")
		}
	}
	var data map[string]json.RawMessage
	if json.Unmarshal(row.Data, &data) == nil {
		mcpAuditCallAttributes(data, attrs)
		mcpAuditDataAttributes(data, attrs, &quoted)
		mcpAuditNamedAttributes(data, attrs, &quoted)
	}
	if attrs["actor"] == "" {
		// The control plane records some steps itself. The request that asked for the
		// step is a record of its own, about the same object.
		attrs["actor"] = mcpUnknownActorValue
	}
	listQuoted(attrs, quoted)
	return attrs
}

// A call of the assistant interface names its tool and the route behind it, both words of
// trstctl's own.
var (
	mcpAuditToolName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,99}$`)
	mcpAuditRoute    = regexp.MustCompile(`^/api/v1/[A-Za-z0-9_./{}-]{1,160}$`)
)

func mcpAuditCallAttributes(data map[string]json.RawMessage, attrs map[string]string) {
	if !strings.HasPrefix(attrs["event_type"], "mcp.") {
		return
	}
	var call struct{ Tool, Method, Path string }
	for key, into := range map[string]*string{"tool": &call.Tool, "method": &call.Method, "path": &call.Path} {
		_ = json.Unmarshal(data[key], into)
	}
	if mcpAuditToolName.MatchString(call.Tool) {
		attrs["tool"] = call.Tool
	}
	if mcpAuditRoute.MatchString(call.Path) && mcpStateWord.MatchString(strings.ToLower(call.Method)) {
		attrs["route"] = call.Method + " " + call.Path
	}
}

func mcpAuditDataAttributes(data map[string]json.RawMessage, attrs map[string]string, quoted *[]string) {
	for _, key := range mcpAuditObjectKeys {
		var value string
		if json.Unmarshal(data[key], &value) != nil {
			continue
		}
		if id, ok := mcpPublicUUID(value); ok {
			kind := strings.TrimSuffix(key, "_id")
			if key == "id" {
				// The first word of the event's name says what it is about: identity.created.
				kind, _, _ = strings.Cut(attrs["event_type"], ".")
			}
			attrs["object_id"], attrs["object_kind"] = id, kind
			break
		}
	}
	for _, key := range []string{"outcome", "status", "reason"} {
		name := map[string]string{"outcome": "outcome", "status": "outcome", "reason": "reason"}[key]
		var word string
		if json.Unmarshal(data[key], &word) == nil && len(word) <= 32 && mcpStateWord.MatchString(word) && attrs[name] == "" {
			attrs[name] = word
			if name == "reason" {
				*quoted = append(*quoted, "reason")
			}
			continue
		}
		var code int
		if key == "status" && json.Unmarshal(data[key], &code) == nil && code >= 100 && code < 600 {
			attrs["http_status"] = strconv.Itoa(code)
		}
	}
}

// mcpAuditNamedAttributes names the object of an event that is about no record with an ID:
// a certificate by its serial number and fingerprint, a secret by its name. An event
// that records who did something in its data, such as a read of a secret, names them.
func mcpAuditNamedAttributes(data map[string]json.RawMessage, attrs map[string]string, quoted *[]string) {
	text := func(key string) string {
		var value string
		if json.Unmarshal(data[key], &value) != nil {
			return ""
		}
		return strings.TrimSpace(value)
	}
	quote := func(name, value string) {
		if value != "" {
			attrs[name] = mcpQuoted(value)
			*quoted = append(*quoted, name)
		}
	}
	kind, _, _ := strings.Cut(attrs["event_type"], ".")
	if attrs["actor"] == "" {
		for _, key := range []string{"principal", "revoked_by", "requester"} {
			if who := text(key); who != "" {
				quote("actor", who)
				break
			}
		}
	}
	if fingerprint := text("fingerprint"); mcpSHA256Hex.MatchString(fingerprint) {
		attrs["object_fingerprint"] = fingerprint
		if attrs["object_kind"] == "" {
			attrs["object_kind"] = kind
		}
	}
	if serial := text("serial"); serial != "" && len(serial) <= 80 && strings.Trim(serial, "0123456789abcdefABCDEF:") == "" {
		attrs["object_serial"] = serial
	}
	if kind != "secret" && attrs["object_id"] != "" {
		return
	}
	name := text("secret")
	if name == "" {
		name = text("name")
	}
	if name != "" {
		quote("object_name", name)
		if attrs["object_kind"] == "" {
			attrs["object_kind"] = kind
		}
	}
}

// mcpAuditZone is the time zone of the question: the offset in which the caller gave
// since or until, when it is not UTC.
func mcpAuditZone(query map[string]string) *time.Location {
	for _, key := range []string{"since", "until"} {
		at, err := time.Parse(time.RFC3339, query[key])
		if _, offset := at.Zone(); err == nil && offset != 0 {
			return time.FixedZone("", offset)
		}
	}
	return nil
}

// Project the event's coordinates, its actor, its object and its outcome. Neither
// the raw data nor query text nor the separate readable_events companions belong in
// model context.
func mcpAuditWindow(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var page mcpAuditPage
	limitText := req.Query["limit"]
	if limitText == "" {
		limitText = mcpAuditPageSize
	}
	limit, err := strconv.Atoi(limitText)
	invalid := errors.New("invalid audit window")
	if err != nil || limit < 1 || limit > 100 || json.Unmarshal(body, &page) != nil || page.Count == nil || page.Events == nil || len(page.Events) != *page.Count || len(page.Events) > limit {
		return mcpCallResponse{}, invalid
	}
	var asOf uint64
	if value := req.Query["as_of"]; value != "" {
		asOf, err = strconv.ParseUint(value, 10, 64)
		if err != nil || asOf == 0 {
			return mcpCallResponse{}, invalid
		}
	}
	types := make(map[string]bool)
	if val := req.Query["type"]; val != "" {
		for _, typ := range strings.Split(val, ",") {
			types[strings.TrimSpace(typ)] = true
		}
	}
	zone := mcpAuditZone(req.Query)
	findings := make([]mcpserver.Finding, 0, len(page.Events))
	refs := make([]string, 0, len(page.Events))
	var last uint64
	for _, row := range page.Events {
		if row.Sequence <= last || row.Time.IsZero() || strings.TrimSpace(row.Type) == "" ||
			(asOf != 0 && row.Sequence > asOf) || (len(types) > 0 && !types[row.Type]) {
			return mcpCallResponse{}, invalid
		}
		last = row.Sequence
		attrs := mcpAuditAttributes(row)
		if zone != nil {
			attrs["local_time"] = row.Time.In(zone).Format(time.RFC3339)
		}
		seq := attrs["sequence"]
		finding := mcpInventoryRecord("audit_event", seq, "audit", "Event "+seq+" · "+attrs["event_type"], row.Time, attrs)
		findings = append(findings, finding)
		refs = append(refs, finding.EvidenceIDs...)
	}
	// The route answers in the order of the events; a reader wants the newest first.
	newest := req.Query["window"] != "earliest"
	var older uint64
	if newest {
		slices.Reverse(findings)
		slices.Reverse(refs)
		if len(page.Events) > 0 {
			older = page.Events[0].Sequence - 1
		}
	}
	// The endpoint has no total or next cursor. A full page might be the
	// last page, so report the boundary without claiming another record.
	limited := len(findings) == limit
	text := fmt.Sprintf("This window contains %d matching audit events. Verify the signed export separately.", len(findings))
	if limited {
		text += " The limit was reached; older or later events may remain. Narrow the filters, or pass next_cursor as query.cursor for the events before these."
	}
	out := mcpResult(tool, text, refs, findings)
	if limited && newest && older > 0 {
		out.NextCursor = strconv.FormatUint(older, 10)
	}
	complete := !limited
	out.Truncated = limited
	out.Sufficient = &complete
	return out, nil
}
