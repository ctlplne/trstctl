// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/eventledger"
	"trstctl.com/trstctl/internal/mcpserver"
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

// Project only the coordinates required to find the event in Change history.
// Neither raw data, actor, query text, caller-supplied names, nor the separate
// readable_events companions belong in model context.
func mcpAuditWindow(tool string, req mcpCallRequest, body []byte) (mcpCallResponse, error) {
	var page struct {
		Count  *int `json:"count"`
		Events []struct {
			Sequence uint64    `json:"sequence"`
			Type     string    `json:"type"`
			Time     time.Time `json:"time"`
		} `json:"events"`
	}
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
	findings := make([]mcpserver.Finding, 0, len(page.Events))
	refs := make([]string, 0, len(page.Events))
	var last uint64
	for _, row := range page.Events {
		if row.Sequence <= last || row.Time.IsZero() || strings.TrimSpace(row.Type) == "" ||
			(asOf != 0 && row.Sequence > asOf) || (len(types) > 0 && !types[row.Type]) {
			return mcpCallResponse{}, invalid
		}
		last = row.Sequence
		kind := "uncatalogued"
		if eventledger.HasEventType(row.Type) {
			kind = row.Type
		}
		seq := strconv.FormatUint(row.Sequence, 10)
		finding := mcpInventoryRecord("audit_event", seq, "audit", "Event "+seq+" · "+kind, row.Time, map[string]string{"sequence": seq, "event_type": kind})
		findings = append(findings, finding)
		refs = append(refs, finding.EvidenceIDs...)
	}
	// The endpoint has no total or next cursor. A full page might be the
	// last page, so report the boundary without claiming another record.
	limited := len(findings) == limit
	text := fmt.Sprintf("This window contains %d matching audit events. Verify the signed export separately.", len(findings))
	if limited {
		text += " The limit was reached. Narrow the filters or use an earlier as_of with window=latest."
	}
	out := mcpResult(tool, text, refs, findings)
	complete := !limited
	out.Truncated = limited
	out.Sufficient = &complete
	return out, nil
}
