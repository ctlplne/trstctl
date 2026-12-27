// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/mcpserver"
)

// Most reads have no reviewed projection of their own, and their tool said only
// that the call worked. The contract types every response field, so such a read
// answers with the fields that cannot carry free text: booleans, numbers, times,
// UUIDs, and strings the contract limits to a declared list. It also returns the
// names of the tenant's objects (see mcp_quoted.go), each as a field of its own.
// Notes, reasons, descriptions and errors are text somebody wrote. They are left
// out, and the answer names the operation that returns them, so they can neither
// leak into a model's context nor give it instructions.

const (
	mcpFactRecords    = 20 // records listed from one collection
	mcpFactAttributes = 48 // facts in one finding
	mcpFactDepth      = 4  // nested objects read within one record
)

// mcpStateFields hold one of the server's own constants. Many are declared as
// plain strings, so the value must also look like such a constant.
var mcpStateFields = map[string]bool{"status": true, "state": true, "phase": true, "severity": true}

var mcpStateWord = regexp.MustCompile(`^[a-z][a-z0-9]*([_-][a-z0-9]+){0,4}$`)

type mcpFacts struct {
	schemas  map[string]*Schema
	lists    []mcpFactList
	next     string
	withheld bool // something in the response was left out
	// change marks the answer of an operation that changed something. It is
	// held to one more rule: no field that can carry a secret is read.
	change bool
	// quoted holds the attributes whose value is a name of the tenant's objects.
	quoted map[string]bool
}

// quotedIn lists which of a record's attributes hold quoted names.
func (f *mcpFacts) quotedIn(facts map[string]string) {
	var names []string
	for name := range facts {
		if f.quoted[name] {
			names = append(names, name)
		}
	}
	listQuoted(facts, names)
}

// mcpFactList is a collection whose records are listed one by one.
type mcpFactList struct {
	name string
	item *Schema
	rows []any
}

func (f *mcpFacts) resolve(s *Schema) *Schema {
	for range mcpFactDepth {
		if s == nil || s.Ref == "" {
			return s
		}
		s = f.schemas[strings.TrimPrefix(s.Ref, "#/components/schemas/")]
	}
	return nil
}

// typed reports whether the contract types anything in a response of this shape.
func (f *mcpFacts) typed(schema *Schema, field string, depth int) bool {
	schema = f.resolve(schema)
	if schema == nil || depth < 0 {
		return false
	}
	switch schema.Type {
	case "boolean", "integer", "number", "array":
		return true
	case "string":
		return len(schema.Enum) > 0 || slices.Contains([]string{"date-time", "date", "uuid"}, schema.Format) || mcpIDField(field) || mcpStateFields[field] || mcpDigestField(field)
	}
	for name, child := range schema.Properties {
		if f.typed(child, name, depth-1) {
			return true
		}
	}
	return false
}

func mcpIDField(name string) bool { return name == "id" || strings.HasSuffix(name, "_id") }

// mcpDigestField names a hash that identifies public data: of a public key, a
// certificate or a document. Its value must be a SHA-256 in hex.
func mcpDigestField(name string) bool {
	return name == "sha256" || name == "fingerprint" || name == "digest" ||
		strings.HasSuffix(name, "_sha256") || strings.HasSuffix(name, "_fingerprint") || strings.HasSuffix(name, "_digest")
}

var mcpSHA256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// mcpSecretWords are the last words of a property name that holds a secret, a
// key, a credential or the text of a certificate. An answer to a change never
// reads such a property, whatever the contract says about its type: the object
// that was made can be named without the value that unlocks it.
var mcpSecretWords = map[string]bool{
	"secret": true, "token": true, "password": true, "passphrase": true, "key": true, "pem": true, "der": true,
	"bearer": true, "otp": true, "credential": true, "credentials": true, "value": true, "signature": true,
	"hmac": true, "seed": true, "code": true, "material": true, "jwt": true, "certificate": true, "chain": true,
	"bundle": true, "csr": true, "payload": true, "data": true, "plaintext": true, "ciphertext": true, "mnemonic": true,
}

// mcpSecretField reports whether a property of this name can hold a secret.
// A digest of public data (sha256, fingerprint) is no secret, unless the name
// says it is a digest of one.
func mcpSecretField(name string) bool {
	words := strings.Split(strings.ToLower(name), "_")
	if mcpDigestField(name) {
		for _, word := range words {
			if mcpSecretWords[word] && word != "key" && word != "certificate" && word != "bundle" && word != "chain" && word != "csr" {
				return true
			}
		}
		return false
	}
	return mcpSecretWords[words[len(words)-1]]
}

func (f *mcpFacts) add(out map[string]string, name, value string) {
	if len(out) >= mcpFactAttributes {
		f.withheld = true
		return
	}
	out[name] = value
}

// read adds what the contract types of one value to out, under names that are
// the contract's own property names. top marks the response itself, whose
// collections are listed; a collection inside a record is only counted.
func (f *mcpFacts) read(schema *Schema, value any, name string, depth int, top bool, out map[string]string) {
	schema = f.resolve(schema)
	if value == nil {
		return
	}
	if schema == nil || depth < 0 {
		f.withheld = true
		return
	}
	switch v := value.(type) {
	case map[string]any:
		if len(schema.Properties) == 0 {
			// A free-key map: its keys are text too.
			f.add(out, name+".count", strconv.Itoa(len(v)))
			f.withheld = f.withheld || len(v) > 0
			return
		}
		for _, key := range slices.Sorted(maps.Keys(v)) {
			child := key
			if name != "" {
				child = name + "." + key
			}
			switch {
			case key == "tenant_id":
				// Always the caller's own.
			case schema.Properties[key] == nil:
				f.withheld = true
			case top && name == "" && key == "next_cursor":
				f.next, _ = v[key].(string)
			default:
				f.read(schema.Properties[key], v[key], child, depth-1, top, out)
			}
		}
	case []any:
		if name == "" {
			name = "items"
		}
		if f.readNameList(schema, v, name, out) {
			return
		}
		f.add(out, name+".count", strconv.Itoa(len(v)))
		if len(v) == 0 {
			return
		}
		if item := f.resolve(schema.Items); top && item != nil && len(item.Properties) > 0 {
			f.lists = append(f.lists, mcpFactList{name: name, item: item, rows: v})
			return
		}
		f.withheld = true
	default:
		field := name[strings.LastIndexByte(name, '.')+1:]
		if text, isText := v.(string); isText && mcpQuotedNames[field] && schema.Type == "string" {
			if text != "" {
				f.add(out, name, mcpQuoted(text))
				f.quoted[name] = true
			}
			return
		}
		if _, isText := v.(string); isText && f.change && mcpSecretField(field) && schema.Format != "date-time" && schema.Format != "date" {
			f.withheld = true
			return
		}
		fact, ok := mcpFact(field, schema, v)
		if !ok {
			f.withheld = true
		} else if fact != "" {
			f.add(out, name, fact)
		}
	}
}

// readNameList adds a list of the tenant's names, such as the DNS names of a
// certificate or the roles of a member, as one attribute holding a JSON array.
func (f *mcpFacts) readNameList(schema *Schema, values []any, name string, out map[string]string) bool {
	field := name[strings.LastIndexByte(name, '.')+1:]
	item := f.resolve(schema.Items)
	if !mcpQuotedLists[field] || item == nil || item.Type != "string" || len(values) == 0 {
		return false
	}
	texts := make([]string, 0, len(values))
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			return false
		}
		texts = append(texts, text)
	}
	f.add(out, name, mcpQuotedList(texts))
	f.quoted[name] = true
	if len(texts) > mcpQuotedListLimit {
		f.withheld = true
	}
	return true
}

// mcpFact returns a value the contract types, checked against that type. An
// empty string says nothing and is not reported as left out.
func mcpFact(field string, schema *Schema, value any) (string, bool) {
	switch v := value.(type) {
	case bool:
		return strconv.FormatBool(v), schema.Type == "boolean"
	case json.Number:
		if schema.Type == "integer" {
			n, err := v.Int64()
			return strconv.FormatInt(n, 10), err == nil
		}
		n, err := v.Float64()
		return strconv.FormatFloat(n, 'g', -1, 64), err == nil && schema.Type == "number"
	case string:
		if v == "" {
			return "", true
		}
		if schema.Type != "string" {
			return "", false
		}
		if len(schema.Enum) > 0 {
			return v, slices.Contains(schema.Enum, v)
		}
		switch schema.Format {
		case "date-time":
			at, err := time.Parse(time.RFC3339Nano, v)
			return at.UTC().Format(time.RFC3339Nano), err == nil
		case "date":
			at, err := time.Parse(time.DateOnly, v)
			return at.Format(time.DateOnly), err == nil
		}
		if schema.Format == "uuid" || mcpIDField(field) {
			return mcpPublicUUID(v)
		}
		if mcpDigestField(field) {
			// The digest of a short secret can be reversed by trying values.
			return v, !mcpSecretField(field) && mcpSHA256Hex.MatchString(v)
		}
		return v, mcpStateFields[field] && len(v) <= 32 && mcpStateWord.MatchString(v)
	}
	return "", false
}

// mcpFactSchema is what the contract says a successful answer of this read
// holds, or nil when the answer is not a JSON document it describes.
func (a *API) mcpFactSchema(rt mcpserver.RESTTool, status int) *Schema {
	if rt.SensitiveResponse {
		return nil
	}
	operation := a.spec.Paths[rt.Path][strings.ToLower(rt.Method)]
	if operation == nil {
		return nil
	}
	return operation.Responses[strconv.Itoa(status)].Content["application/json"].Schema
}

// mcpTypedFacts answers a read that has no reviewed projection. It reports
// false when there is nothing typed to say, and the caller then gets a receipt.
func (a *API) mcpTypedFacts(tool string, rt mcpserver.RESTTool, status int, body []byte) (mcpCallResponse, bool) {
	schema := a.mcpFactSchema(rt, status)
	if schema == nil {
		return mcpCallResponse{}, false
	}
	var value any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&value); err != nil {
		return mcpCallResponse{}, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return mcpCallResponse{}, false
	}
	change := rt.Impact() != mcpserver.Read
	f := &mcpFacts{schemas: a.spec.Components.Schemas, quoted: map[string]bool{}, change: change}
	top := map[string]string{}
	f.read(schema, value, "", mcpFactDepth, true, top)
	if len(top) == 0 {
		return mcpCallResponse{}, false
	}
	f.quotedIn(top)

	operation := "operation:" + rt.OperationID
	route := rt.Method + " " + rt.Path
	ev := mcpEvidence{citations: []string{route}, text: "Read " + route + "."}
	kind, summary := "response_facts", "What the response says about itself."
	if change {
		kind, summary = "change_facts", "What the change made, as the response states it."
		ev.text = mcpChangeText(rt, status) + " The change is recorded."
	}
	ev.findings = append(ev.findings, mcpserver.Finding{
		FindingID: kind + ":" + operation, Kind: kind, Summary: summary,
		EvidenceIDs: []string{operation}, Source: "rest", ObservedAt: mcpFactTime(top),
		Confidence: mcpserver.ConfidenceRecorded, Attributes: top,
	})
	for _, list := range f.lists {
		if !f.typed(list.item, "", mcpFactDepth) {
			f.withheld = true // records of text; the count says how many
			continue
		}
		shown := list.rows[:min(len(list.rows), mcpFactRecords)]
		if len(shown) < len(list.rows) {
			ev.truncated = true
		}
		ev.notes = append(ev.notes, fmt.Sprintf("%d of %d records in %s are listed.", len(shown), len(list.rows), list.name))
		for i, row := range shown {
			facts := map[string]string{}
			f.read(list.item, row, "", mcpFactDepth, false, facts)
			f.quotedIn(facts)
			ref := fmt.Sprintf("%s:%s#%d", rt.OperationID, list.name, i+1)
			if id, ok := mcpPublicUUID(facts["id"]); ok {
				ref = rt.OperationID + ":" + list.name + ":" + id
			}
			ev.findings = append(ev.findings, mcpserver.Finding{
				FindingID: "response_record:" + ref, Kind: "response_record",
				Summary:     fmt.Sprintf("Record %d of %d in %s.", i+1, len(list.rows), list.name),
				EvidenceIDs: []string{operation, "response_record:" + ref}, Source: "rest", ObservedAt: mcpFactTime(facts),
				Confidence: mcpserver.ConfidenceRecorded, Attributes: facts,
			})
		}
	}
	if f.next != "" {
		ev.truncated = true
		// A cursor can encode a name. Pass on only one that encodes an ID.
		if id, err := decodeCursor(f.next); err == nil {
			if _, ok := mcpPublicUUID(id); ok {
				ev.nextCursor = f.next
			}
		}
		if ev.nextCursor == "" {
			ev.notes = append(ev.notes, "More records follow. Page through them with the operation itself.")
		}
	}
	if f.withheld {
		ev.notes = append(ev.notes, "Free text that people wrote (notes, reasons, descriptions, errors) and anything the contract does not type is left out. "+mcpPersonReads)
	}
	empty := mcpFactsMissing(rt.OperationID, top)
	if empty != "" {
		ev.notes = append(ev.notes, empty)
	}
	result := ev.result(tool)
	if f.withheld || empty != "" {
		sufficient := false
		result.Sufficient = &sufficient
	}
	return result, true
}

// mcpChangeText says which change returned which answer.
func mcpChangeText(rt mcpserver.RESTTool, status int) string {
	summary := strings.TrimSpace(rt.Summary)
	if summary == "" {
		summary = rt.Method + " " + rt.Path
	}
	return fmt.Sprintf("%s returned %d.", summary, status)
}

// mcpFactsNeeded names, for a read whose answer can be empty of the very thing it is
// asked for, the facts that must be present for the answer to count as one.
var mcpFactsNeeded = map[string]struct {
	prefixes []string
	missing  string
}{
	"getIdentityDeploymentEvidence": {[]string{"receipt.", "certificate."},
		"No completed deployment or rollback is recorded for this identity, so nothing says where it is installed. Check its connector deliveries."},
}

// mcpFactsMissing says what an answer lacks when none of the facts its read exists
// to give are present.
func mcpFactsMissing(operation string, facts map[string]string) string {
	need, ok := mcpFactsNeeded[operation]
	if !ok {
		return ""
	}
	for name := range facts {
		for _, prefix := range need.prefixes {
			if strings.HasPrefix(name, prefix) {
				return ""
			}
		}
	}
	return need.missing
}

// mcpPersonReads says where what an answer leaves out can be read. A key for an assistant
// opens the assistant interface only, so it is never sent to another address.
const mcpPersonReads = "A person can read it in the console or with trstctl-cli."

// mcpFactTime is when the evidence was last observed or changed, if it says so.
func mcpFactTime(facts map[string]string) *time.Time {
	for _, name := range []string{"observed_at", "updated_at", "created_at"} {
		if at, err := time.Parse(time.RFC3339Nano, facts[name]); err == nil {
			return mcpserver.At(at)
		}
	}
	return nil
}

// mcpReadUsage says before a call what a read without a reviewed projection
// returns.
func (a *API) mcpReadUsage(rt mcpserver.RESTTool) string {
	facts := mcpFacts{schemas: a.spec.Components.Schemas}
	if !facts.typed(a.mcpFactSchema(rt, http.StatusOK), "", mcpFactDepth) {
		return " Receipt only. " + mcpPersonReads
	}
	return " Returns counts, states, numbers, times, IDs and the names of the tenant's objects, each quoted as data. Free text that people wrote is left out. " + mcpPersonReads
}
