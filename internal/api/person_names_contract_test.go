// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// With single sign-in the subject of a person is an ID that nobody knows. This walks every
// answer of the API contract. A field that says who did or decided something has the name
// beside it (signInFields), or is listed here with the reason why it names no person. A new
// field fails until somebody says which it is.

var looksLikeAPerson = regexp.MustCompile(`(^|_)(actor|approver|approvers|requester|reviewer|responder|assignee|witness|operator|principal|subject|sponsor|signer|decider|by)$|_by_(id|subject|ref)$|^(principal|operator|responder|actor)_(id|subject)$`)

// sentByACaller lists objects that a caller writes and reads back. An answer adds nothing to
// them, so that the caller can send them again as they are.
var sentByACaller = []string{
	"change.plan.report.assignee", "change.report.assignee", "change.plan.report.approval.by",
	"change.plan.report.exception.by", "change.report.approval.by", "change.report.exception.by",
	"secret_projects.members.subject", "normalized_request.subject",
	"approval_exceptions.by",     // the requester as a certificate rule excepts them, kept as the rule was written
	"approved_request.principal", // what started the ceremony, kept as it was sent
}

// namesNoPerson lists, by field name, values that look like a person's and are none.
var namesNoPerson = map[string]string{
	"attested_subject":    "the subject of a workload's attestation",
	"blocked_by":          "the control that blocks an attack path",
	"certificate_subject": "the subject name in a certificate",
	"consumer_subject":    "the subject of a cloud workload",
	"delivered_by":        "the mechanism that delivers a secret",
	"enrolled_by":         "an account of an Active Directory forest, not a sign-in of this installation",
	"denied_by":           "the rule that denies access",
	"ends_by":             "what ends an identity",
	"held_by":             "who else holds a name, or the holder of a workload identity",
	"protected_by":        "a sentence about the rule that protects the asked names",
	"last_swept_by":       "the collector that last swept a network segment",
	"principal_id":        "the ID of a cloud principal",
	"renew_by":            "a date",
	"replaced_by_id":      "a certificate",
	"requested_by_ref":    "the pseudonym that privacy records keep in place of a subject",
	"responder_subject":   "the subject name of an OCSP responder's certificate",
	"revoke_by":           "how a certificate authority identifies what to revoke",
	"signer":              "the signer of a region",
	"ssh_principal":       "the account name in an SSH certificate",
	"issuer_subject":      "the subject name of a certificate authority",
	"key_generated_by":    "where a key was made",
	"made_on_host_by":     "the account on the host that ran the command",
	"observed_by":         "the collector that observed a template",
	"published_by":        "the certificate authorities or trust domain that publish a template or key; a person's publication is covered below",
}

func TestEveryAnswerThatNamesAPersonCarriesTheName(t *testing.T) {
	raw, err := os.ReadFile("testdata/openapi.golden.json") // TestOpenAPIGolden keeps it current
	if err != nil {
		t.Fatal(err)
	}
	var contract struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]contractSchema `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw, &contract); err != nil {
		t.Fatal(err)
	}
	missing := map[string]string{}
	used := map[string]bool{}
	named := 0
	var walk func(s contractSchema, operation, path string, seen []string)
	walk = func(s contractSchema, operation, path string, seen []string) {
		if name, ok := strings.CutPrefix(s.Ref, "#/components/schemas/"); ok {
			if !slices.Contains(seen, name) {
				walk(contract.Components.Schemas[name], operation, path, append(seen, name))
			}
			return
		}
		for name, property := range s.Properties {
			walk(property, operation, path+name+".", seen)
			isText := property.Type == "string" || property.Type == "array" && property.Items != nil && property.Items.Type == "string"
			if !isText || !looksLikeAPerson.MatchString(name) {
				continue
			}
			_, one := s.Properties[name+"_person"]
			_, many := s.Properties[name+"_people"]
			sent := slices.ContainsFunc(sentByACaller, func(suffix string) bool { return strings.HasSuffix(path+name, suffix) })
			switch {
			case sent:
			// A signed record stays as it was signed; its envelope repeats who to name.
			case operation == "getCertificateAssuranceRecord" && strings.HasPrefix(path, "record."):
			case one || many:
				named++
			case namesNoPerson[name] != "":
				used[name] = true
			case name == "subject" && s.Properties["display_name"].Type != "": // the object names it itself
			case name == "subject" && slices.ContainsFunc(credentialMarks, func(f string) bool { _, ok := s.Properties[f]; return ok }):
			case name == "subject" && s.Properties["subject"].Type != "string":
			default:
				missing[operation+" "+path+name] = name
			}
		}
		if s.Items != nil {
			walk(*s.Items, operation, path, seen)
		}
		for _, one := range slices.Concat(s.OneOf, s.AnyOf, s.AllOf) {
			walk(one, operation, path, seen)
		}
		var values contractSchema
		if json.Unmarshal(s.AdditionalProperties, &values) == nil {
			walk(values, operation, path+"*.", seen)
		}
	}
	for _, methods := range contract.Paths {
		for _, rawOperation := range methods {
			var operation struct {
				OperationID string `json:"operationId"`
				Responses   map[string]struct {
					Content map[string]struct {
						Schema contractSchema `json:"schema"`
					} `json:"content"`
				} `json:"responses"`
			}
			if json.Unmarshal(rawOperation, &operation) != nil {
				continue // a path carries more than operations
			}
			for code, response := range operation.Responses {
				for _, content := range response.Content {
					if strings.HasPrefix(code, "2") {
						walk(content.Schema, operation.OperationID, "", nil)
					}
				}
			}
		}
	}
	for field := range missing {
		t.Errorf("%q can name a person and shows only the ID: add its field name to signInFields, "+
			"or to namesNoPerson with the reason", field)
	}
	for name := range namesNoPerson {
		if !used[name] {
			t.Errorf("%q is listed as naming no person and no answer needs the entry", name)
		}
	}
	if named < 100 {
		t.Errorf("only %d answer fields carry a name: the walk or addPersonFields is broken", named)
	}
}
