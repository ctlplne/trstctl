// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"strings"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// With a company's single sign-in the subject of a person is an ID that nobody knows. The
// records keep the ID. An answer carries, beside each field that says who did or decided
// something, the name and address that the sign-in brought: "actor" gets "actor_person",
// "approvers" gets "approvers_people". The names are added here, after the handler and after
// the recorder of repeated commands, so no second copy of them exists that an erasure would miss.

// signInFields are the field names under which an answer carries the subject of somebody.
var signInFields = map[string]bool{
	"accepted_by": true, "accountable_owner": true, "acknowledged_by": true, "actioned_by": true, "activated_by": true, "actor": true, "added_by": true, "agreed_by": true, "approved_by": true,
	"approver": true, "approver_subject": true, "approvers": true, "assigned_by": true, "assignee": true,
	"attached_by": true, "by": true, "carried_by": true, "ceremony_approved_by": true, "ceremony_opened_by": true, "closed_by": true, "consent_by": true,
	"created_by": true, "cut_over_by": true, "decided_by": true, "decision_by": true, "declared_by": true,
	"defined_by": true, "disabled_by": true, "enabled_by": true, "ended_by": true, "explained_by": true, "granted_by": true,
	"imported_by": true, "installed_by": true, "issued_by": true, "last_transition_actor": true, "linked_by": true,
	"minted_by": true, "moved_by": true, "notified_approvers": true, "offboarded_by": true, "operator": true,
	"opened_by": true, "operator_id": true, "ownership_verified_by": true, "placed_by": true, "principal": true, "provisioned_by": true,
	"queued_by": true, "recipient_ref": true, "registered_by": true, "released_by": true, "removed_by": true,
	"renewed_by": true, "replaced_by": true, "requested_by": true, "requester": true, "requester_subject": true,
	"reset_by": true, "responder": true, "responder_id": true, "retire_approved_by": true, "retired_by": true, "reviewer": true,
	"reviewed_by": true, "reviewer_subject": true, "revocation_requested_by": true, "revoked_by": true, "rolled_back_by": true,
	"saved_by": true, "set_by": true, "standing_approval_principal": true, "started_by": true, "subject": true,
	"triage_actor": true, "triage_assignee": true, "trigger_subject": true, "updated_by": true, "written_by": true,
}

// credentialMarks mark an object whose "subject" is the subject of a certificate or of
// another credential, and no person.
var credentialMarks = []string{"not_after", "serial", "serial_number", "fingerprint", "spiffe_id", "algorithm", "cert_der", "certificate_pem"}

// addPersonFields declares, in every schema that no request uses, the field beside each
// signInFields field. A request schema is left alone: a caller never sends a name.
func addPersonFields(routes []route, schemas map[string]*Schema) {
	sent := map[*Schema]bool{}
	for _, r := range routes {
		if r.reqSchema != "" {
			visitSchema(schemas[r.reqSchema], schemas, sent, func(*Schema) {})
		}
	}
	seen := map[*Schema]bool{}
	for _, schema := range schemas {
		visitSchema(schema, schemas, seen, func(s *Schema) {
			if sent[s] {
				return
			}
			for name, property := range s.Properties {
				// An object with a display name of its own already names its subject.
				if !signInFields[name] || name == "subject" && (s.Properties["display_name"] != nil || hasAny(s, credentialMarks)) {
					continue
				}
				switch {
				case property.Type == "string":
					s.Properties[name+"_person"] = &Schema{Type: "string", namesField: name,
						Description: "The name and address that this person's sign-in brought. Present when known and the caller may read people."}
				case property.Type == "array" && property.Items != nil && property.Items.Type == "string":
					s.Properties[name+"_people"] = &Schema{Type: "array", Items: str(), namesField: name,
						Description: "Names and addresses in the order of " + name + "; empty where unknown. Present when known and the caller may read people."}
				}
			}
		})
	}
}

func hasAny(s *Schema, names []string) bool {
	for _, name := range names {
		if s.Properties[name] != nil {
			return true
		}
	}
	return false
}

// visitSchema calls visit once for every schema that s holds, following references.
func visitSchema(s *Schema, schemas map[string]*Schema, seen map[*Schema]bool, visit func(*Schema)) {
	if s == nil || seen[s] {
		return
	}
	seen[s] = true
	visit(s)
	visitSchema(schemas[refName(s)], schemas, seen, visit)
	visitSchema(s.Items, schemas, seen, visit)
	visitSchema(s.AdditionalProperties, schemas, seen, visit)
	for _, one := range s.OneOf {
		visitSchema(one, schemas, seen, visit)
	}
	for name, property := range s.Properties {
		if property.namesField != name {
			visitSchema(property, schemas, seen, visit)
		}
	}
}

func refName(s *Schema) string { return strings.TrimPrefix(s.Ref, "#/components/schemas/") }

// answersNamePeople reports whether an answer of this schema can carry a name.
func answersNamePeople(schema string, schemas map[string]*Schema) bool {
	found := false
	visitSchema(schemas[schema], schemas, map[*Schema]bool{}, func(s *Schema) {
		found = found || s.namesField != ""
	})
	return found
}

// namePeople adds names to the successful JSON answers of next for a caller who may read
// people (access:read). Everybody else gets the answer as it is, with IDs.
func (a *API) namePeople(schema string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
		if !ok || a.store == nil || !a.mayReadPeople(r, principal) {
			next(w, r)
			return
		}
		held := &heldResponse{ResponseWriter: w, status: http.StatusOK}
		defer func() { secret.Wipe(held.body.Bytes()) }()
		next(held, r)
		body := held.body.Bytes()
		media, _, _ := mime.ParseMediaType(w.Header().Get("Content-Type"))
		if held.status >= 200 && held.status < 300 && media == "application/json" {
			named, err := a.withNames(r.Context(), principal.TenantID, a.spec.Components.Schemas[schema], body)
			if err != nil {
				// The answer is complete without names; it must not be lost with them.
				a.logInternalError(w, err)
			} else if named != nil {
				defer secret.Wipe(named)
				body = named
				w.Header().Del("Content-Length")
			}
		}
		w.WriteHeader(held.status)
		_, _ = w.Write(body)
	}
}

func (a *API) mayReadPeople(r *http.Request, principal authz.Principal) bool {
	scope := authz.Scope{TenantID: principal.TenantID}
	return principal.Can(authz.AccessRead, scope) && a.checkABAC(r.Context(), r, principal, authz.AccessRead, scope) == nil
}

// heldResponse keeps the status and body until the names are added. Headers go to the
// real response.
type heldResponse struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (h *heldResponse) WriteHeader(status int)      { h.status = status }
func (h *heldResponse) Write(b []byte) (int, error) { return h.body.Write(b) }

// namedField is one field of an answer that waits for its name.
type namedField struct {
	object       map[string]any
	field, named string
}

// withNames returns body with the names added, or nil when nobody in it has a known name.
// It asks the store once, whatever the number of rows.
func (a *API) withNames(ctx context.Context, tenantID string, schema *Schema, body []byte) ([]byte, error) {
	var answer any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&answer); err != nil {
		return nil, err
	}
	var fields []namedField
	a.personFieldsIn(schema, answer, &fields)
	var subjects []string
	for _, f := range fields {
		for _, subject := range subjectsOf(f.object[f.field]) {
			if subject != "" {
				subjects = append(subjects, subject)
			}
		}
	}
	if len(subjects) == 0 {
		return nil, nil
	}
	names, err := a.store.SubjectNames(ctx, tenantID, subjects)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	for _, f := range fields {
		if _, one := f.object[f.field].(string); one {
			if name := names[subjectsOf(f.object[f.field])[0]]; name != "" {
				f.object[f.named] = name
			}
			continue
		}
		list, known := []string{}, false
		for _, subject := range subjectsOf(f.object[f.field]) {
			list, known = append(list, names[subject]), known || names[subject] != ""
		}
		if known {
			f.object[f.named] = list
		}
	}
	return json.Marshal(answer)
}

func (a *API) personFieldsIn(s *Schema, value any, out *[]namedField) {
	if s == nil {
		return
	}
	if s.Ref != "" {
		s = a.spec.Components.Schemas[refName(s)]
		if s == nil {
			return
		}
	}
	for _, one := range s.OneOf {
		a.personFieldsIn(one, value, out)
	}
	switch typed := value.(type) {
	case []any:
		for _, item := range typed {
			a.personFieldsIn(s.Items, item, out)
		}
	case map[string]any:
		for name, property := range s.Properties {
			if property.namesField != "" {
				if typed[property.namesField] != nil {
					*out = append(*out, namedField{object: typed, field: property.namesField, named: name})
				}
				continue
			}
			a.personFieldsIn(property, typed[name], out)
		}
		if s.AdditionalProperties != nil {
			for _, item := range typed {
				a.personFieldsIn(s.AdditionalProperties, item, out)
			}
		}
	}
}

// subjectsOf reads a string or a list of strings.
func subjectsOf(value any) []string {
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		out := make([]string, len(typed))
		for i, item := range typed {
			out[i], _ = item.(string)
		}
		return out
	}
	return nil
}
