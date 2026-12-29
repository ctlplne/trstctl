// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"encoding/pem"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// mcpPublicResultLimit bounds each value that a tool hands back as the result of a CA or
// code-signing step. A larger answer stays with the REST route.
const mcpPublicResultLimit = 64 << 10

// mcpPublicResults names, per operation, the fields of its answer that the next step needs:
// a signed certificate, a certificate request, the id of the authority that was made and the
// public name of its signer handle. All of it is public. A field is passed on only if it is
// one of those kinds of value, so that a key or a secret never reaches the answer.
var mcpPublicResults = map[string][]string{
	"issueIntermediateCAFromCSR":   {"certificate_pem", "serial", "not_after", "certificate_id"},
	"createCodeSigningKeyCSR":      {"key_id", "csr_pem"},
	"prepareExistingImportCSR":     {"ceremony_id", "parent_id", "issuer_sha256", "csr_pem", "signer_handle"},
	"createOfflineIntermediateCSR": {"ceremony_id", "parent_id", "csr_pem", "signer_handle"},
	"createRootCA":                 {"id", "kind", "status", "common_name", "serial", "not_after", "signer_handle", "certificate_pem"},
	"createIntermediateCA":         {"id", "parent_id", "kind", "status", "common_name", "serial", "not_after", "signer_handle", "certificate_pem"},
}

// mcpPublicResult answers a successful call with the public result that the next step needs.
// It reports false for any other operation, and for an answer that holds none of the fields.
func mcpPublicResult(tool, operation string, status int, body []byte) (mcpCallResponse, bool) {
	fields, ok := mcpPublicResults[operation]
	if !ok || status < 200 || status >= 300 {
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
		var text string
		if json.Unmarshal(raw, &text) != nil {
			continue
		}
		if value, public := mcpPublicValue(field, text); public {
			attributes[field] = value
		}
	}
	if len(attributes) == 0 {
		return mcpCallResponse{}, false
	}
	text := "The call ran and its public result is in the attributes of this finding. No key or secret is returned."
	return mcpResult(tool, text, []string{"operation:" + operation}, []mcpserver.Finding{{
		FindingID: "public_result:" + operation, Kind: "public_result", Summary: "The public result of the call, as the route returned it.",
		EvidenceIDs: []string{"operation:" + operation}, Source: "rest", ObservedAt: mcpserver.At(time.Now()),
		Confidence: mcpserver.ConfidenceRecorded, Attributes: attributes,
	}}), true
}

// mcpPublicValue reports whether a value is public, and what to return of it. A PEM field holds
// certificates or certificate requests only; any other field is one short line.
func mcpPublicValue(field, text string) (string, bool) {
	if text == "" || len(text) > mcpPublicResultLimit {
		return "", false
	}
	if !strings.HasSuffix(field, "_pem") {
		return text, len(text) <= 256 && !strings.ContainsAny(text, "\r\n")
	}
	rest := []byte(text)
	for len(strings.TrimSpace(string(rest))) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" && block.Type != "CERTIFICATE REQUEST" {
			return "", false
		}
	}
	return text, true
}
