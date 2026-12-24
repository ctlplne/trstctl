// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

const secretSentinel = "Z-SECRET-VALUE"

// sentinelValue builds a response of the declared shape in which every string
// is valid for its declared type and, where it can be free text, carries a
// sentinel that must never reach a model.
func sentinelValue(schemas map[string]*Schema, s *Schema, depth int) any {
	for s != nil && s.Ref != "" {
		s = schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
	}
	if s == nil || depth < 0 {
		return secretSentinel
	}
	switch s.Type {
	case "boolean":
		return true
	case "integer", "number":
		return 7
	case "array":
		return []any{sentinelValue(schemas, s.Items, depth-1)}
	case "object":
		out := map[string]any{}
		for name, child := range s.Properties {
			out[name] = sentinelValue(schemas, child, depth-1)
		}
		return out
	}
	switch {
	case len(s.Enum) > 0:
		return s.Enum[0]
	case s.Format == "uuid":
		return "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10"
	case s.Format == "date-time":
		return "2027-01-31T09:30:00Z"
	}
	return secretSentinel
}

// secretNamed lists the property names of a response schema that can hold a
// secret.
func secretNamed(schemas map[string]*Schema, s *Schema, depth int, found map[string]bool) {
	for s != nil && s.Ref != "" {
		s = schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
	}
	if s == nil || depth < 0 {
		return
	}
	for name, child := range s.Properties {
		if mcpSecretField(name) {
			found[name] = true
		}
		secretNamed(schemas, child, depth-1, found)
	}
	secretNamed(schemas, s.Items, depth-1, found)
}

// A change answers with the object it made: IDs, states, times, numbers and the
// names it was given. It never answers with a secret, a token, a key or the
// text of a certificate, whatever the contract declares for the property that
// holds it. Every change route is tried with a response in which every such
// property is filled.
func TestChangeAnswersNeverCarryASecretFromAnyChangeRoute(t *testing.T) {
	a := typedFactsAPI()
	routes, withFacts := 0, 0
	secretNames := map[string]bool{}
	for _, rt := range a.routes() {
		tool := mcpserver.RESTTool{Method: rt.method, Path: rt.path, OperationID: rt.opID, Mutation: rt.mutation, SensitiveResponse: rt.sensitiveResponse}
		if tool.Impact() == mcpserver.Read || !mcpRESTToolCandidate(rt) {
			continue
		}
		routes++
		for _, code := range []int{http.StatusOK, http.StatusCreated, http.StatusAccepted} {
			schema := a.mcpFactSchema(tool, code)
			if schema == nil {
				continue
			}
			secretNamed(a.spec.Components.Schemas, schema, 7, secretNames)
			body, err := json.Marshal(sentinelValue(a.spec.Components.Schemas, schema, 7))
			if err != nil {
				t.Fatal(err)
			}
			result, ok := a.mcpTypedFacts("rest_probe", tool, code, body)
			if !ok {
				continue
			}
			withFacts++
			for _, f := range result.Findings {
				for name, value := range f.Attributes {
					field := name[strings.LastIndexByte(name, '.')+1:]
					if mcpSecretField(field) && !mcpPlainFact(value) {
						t.Errorf("%s: %s answers with %s", rt.opID, strconv.Itoa(code), name)
					}
					quoted := mcpQuotedNames[field] || mcpQuotedLists[field]
					if strings.Contains(value, secretSentinel) && !quoted {
						t.Errorf("%s: attribute %s carries text of the response: %q", rt.opID, name, value)
					}
				}
			}
		}
	}
	if routes < 300 || withFacts < 100 {
		t.Fatalf("tried %d change routes, %d with facts", routes, withFacts)
	}
	// The sweep must have met what it is meant to keep out.
	for _, name := range []string{"token", "secret", "private_key", "certificate_pem"} {
		var met bool
		for found := range secretNames {
			met = met || found == name || strings.HasSuffix(found, "_"+strings.SplitN(name, "_", 2)[0])
		}
		if !met {
			t.Logf("no change response declares a property like %q", name)
		}
	}
	if len(secretNames) == 0 {
		t.Fatal("no change response declares a property that can hold a secret; the sweep proves nothing")
	}
}

// The rule itself: a property that can hold a secret is left out of a change's
// answer even when the contract types it as an ID, a state or a list value.
func TestChangeAnswerLeavesOutPropertiesThatCanHoldASecret(t *testing.T) {
	a := typedFactsAPI()
	schema := object(map[string]*Schema{
		"id": uuid(), "status": str(), "name": str(), "created_at": timestamp(), "count": {Type: "integer"},
		"client_secret": uuid(), "api_token": {Type: "string", Enum: []string{"one"}}, "password": str(),
		"private_key": str(), "certificate_pem": str(), "token_id": uuid(), "token_expires_at": timestamp(),
		"sha256": str(), "secret_name": str(),
	})
	schemas := a.spec.Components.Schemas
	response := map[string]any{ // #nosec G101 -- fictitious values that exercise the rule (CWE-798)
		"id": "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f10", "status": "active", "name": "billing", "created_at": "2027-01-31T09:30:00Z", "count": json.Number("3"),
		"client_secret": "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f11", "api_token": "one", "password": "active",
		"private_key": "active", "certificate_pem": "active", "token_id": "0a6cbd4e-54a5-4c07-9a3c-0b8a1d1a7f12",
		"token_expires_at": "2027-02-01T00:00:00Z", "sha256": strings.Repeat("ab", 32), "secret_name": "billing-db",
	}
	for _, change := range []bool{true, false} {
		facts := &mcpFacts{schemas: schemas, quoted: map[string]bool{}, change: change}
		out := map[string]string{}
		facts.read(schema, response, "", mcpFactDepth, true, out)
		for _, kept := range []string{"id", "status", "name", "created_at", "count", "token_id", "token_expires_at", "sha256"} {
			if _, ok := out[kept]; !ok {
				t.Errorf("change=%t: %s was left out: %v", change, kept, out)
			}
		}
		for _, secret := range []string{"client_secret", "api_token", "password", "private_key", "certificate_pem"} {
			if _, ok := out[secret]; ok && change {
				t.Errorf("%s is in the answer to a change", secret)
			}
		}
		if change && !facts.withheld {
			t.Error("an answer with a property left out does not say so")
		}
	}
}

// The two reads that returned public data and still answered only a receipt
// answer with the digest that identifies the key.
func TestPublicKeyReadsAnswerWithTheirDigest(t *testing.T) {
	a := typedFactsAPI()
	digest := strings.Repeat("0a", 32)
	for operation, body := range map[string]string{
		"getReportSigningKey":      `{"public_key_pem":"-----BEGIN PUBLIC KEY-----","public_key_der":"AAAA","sha256":"` + digest + `"}`,
		"getRevocationEvidenceKey": `{"public_der":"AAAA","spki_sha256":"` + digest + `"}`,
	} {
		var rt mcpserver.RESTTool
		for _, candidate := range a.RegisteredMCPRESTTools() {
			if candidate.OperationID == operation {
				rt = candidate
			}
		}
		if rt.OperationID == "" {
			// The revocation evidence key belongs to the licensed edition.
			continue
		}
		result, ok := a.mcpTypedFacts("rest_probe", rt, http.StatusOK, []byte(body))
		if !ok || len(result.Findings) != 1 {
			t.Fatalf("%s: answered %+v", operation, result)
		}
		got := result.Findings[0].Attributes
		if got["sha256"] != digest && got["spki_sha256"] != digest {
			t.Errorf("%s: the digest is missing: %v", operation, got)
		}
		for name := range got {
			if strings.Contains(name, "pem") || strings.Contains(name, "der") {
				t.Errorf("%s: the key itself is in the answer: %v", operation, got)
			}
		}
	}
	if !mcpDigestField("sha256") || mcpSHA256Hex.MatchString("abc") {
		t.Error("digest fields are not told from text")
	}
}

// mcpPlainFact reports whether a fact is a boolean, a number or a time, which
// cannot carry a secret whatever its property is called.
func mcpPlainFact(value string) bool {
	if value == "true" || value == "false" {
		return true
	}
	if _, err := strconv.ParseFloat(value, 64); err == nil {
		return true
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

// oneTimeSecretField names the properties that hold a secret shown once.
var oneTimeSecretField = map[string]bool{
	"secret": true, "client_secret": true, "token": true, "api_token": true, "access_token": true, "refresh_token": true,
	"password": true, "passphrase": true, "private_key": true, "private_key_pem": true, "secret_key": true,
	"secret_access_key": true, "api_key": true, "bearer": true, "otp": true, "recovery_codes": true,
}

func responseProperties(schemas map[string]*Schema, s *Schema, depth int, found map[string]bool) {
	for s != nil && s.Ref != "" {
		s = schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
	}
	if s == nil || depth < 0 {
		return
	}
	for name, child := range s.Properties {
		found[name] = true
		responseProperties(schemas, child, depth-1, found)
	}
	responseProperties(schemas, s.Items, depth-1, found)
}

// An operation whose answer holds a secret that is shown once is never a tool:
// the answer to a tool is read by a model and kept in its context.
func TestOperationsThatReturnASecretAreNotTools(t *testing.T) {
	a := typedFactsAPI()
	met := 0
	for _, rt := range a.routes() {
		if !rt.mutation && rt.method != http.MethodDelete {
			continue
		}
		operation := a.spec.Paths[openapiPath(rt.path)][strings.ToLower(rt.method)]
		if operation == nil {
			continue
		}
		props := map[string]bool{}
		for code, response := range operation.Responses {
			if strings.HasPrefix(code, "2") {
				responseProperties(a.spec.Components.Schemas, response.Content["application/json"].Schema, 6, props)
			}
		}
		for name := range props {
			if !oneTimeSecretField[name] {
				continue
			}
			met++
			if mcpRESTToolCandidate(rt) {
				t.Errorf("%s answers with %s and is a tool", rt.opID, name)
			}
		}
	}
	if met == 0 {
		t.Fatal("no operation answers with a secret; the sweep proves nothing")
	}
}
