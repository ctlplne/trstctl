// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// mcpTransitOutputLimit bounds each value that a transit tool hands back. A
// larger answer stays with the REST route, which has no such bound.
const mcpTransitOutputLimit = 64 << 10

// mcpTransitOutputs names, per operation, the fields of its answer that are the
// result of the call: a ciphertext, a MAC or a signature. They are not secrets
// of trstctl, and the caller has to be able to use them. The answer never holds
// the plaintext or the message that was sent, and decrypt is no tool at all.
var mcpTransitOutputs = map[string][]string{
	"encryptTransit": {"ciphertext", "version"},
	"rewrapTransit":  {"ciphertext", "version"},
	"hmacTransit":    {"hmac"},
	"signTransit":    {"signature", "public_der"},
}

// mcpTransitResult answers an approved transit call with its result. It reports
// false for any other operation.
func mcpTransitResult(tool, operation string, status int, body []byte) (mcpCallResponse, bool) {
	fields, ok := mcpTransitOutputs[operation]
	if !ok {
		return mcpCallResponse{}, false
	}
	var answer map[string]json.RawMessage
	if err := json.Unmarshal(body, &answer); err != nil {
		return mcpCallResponse{}, false
	}
	attributes := map[string]string{}
	for _, field := range fields {
		raw, present := answer[field]
		if !present {
			continue
		}
		if field == "version" {
			var version int
			if json.Unmarshal(raw, &version) == nil {
				attributes["key_version"] = strconv.Itoa(version)
			}
			continue
		}
		var text string
		if json.Unmarshal(bytes.TrimSpace(raw), &text) != nil || len(text) > mcpTransitOutputLimit {
			return mcpTransitTooLarge(tool, operation), true
		}
		attributes[field] = text
	}
	if len(attributes) == 0 {
		return mcpCallResponse{}, false
	}
	now := time.Now()
	summary := "The result of the transit call, as the route returned it."
	text := "The call ran and its result is in the attributes of this finding. The data that you sent is not returned."
	return mcpResult(tool, text, []string{"operation:" + operation}, []mcpserver.Finding{{
		FindingID: "transit_result:" + operation, Kind: "transit_result", Summary: summary,
		EvidenceIDs: []string{"operation:" + operation}, Source: "rest", ObservedAt: mcpserver.At(now),
		Confidence: mcpserver.ConfidenceRecorded, Attributes: attributes,
	}}), true
}

func mcpTransitTooLarge(tool, operation string) mcpCallResponse {
	text := "The call ran, but its result is larger than an assistant answer can hold. Repeat it with the REST route for the same operation, with a smaller input."
	return mcpResult(tool, text, []string{"operation:" + operation}, []mcpserver.Finding{{
		FindingID: "transit_result:" + operation, Kind: "transit_result", Summary: text,
		EvidenceIDs: []string{"operation:" + operation}, Source: "rest", ObservedAt: mcpserver.At(time.Now()),
		Confidence: mcpserver.ConfidenceRecorded,
	}})
}
