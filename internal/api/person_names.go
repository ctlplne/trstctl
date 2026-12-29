// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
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
//
// The names are written into the bytes of the answer. Nothing else of it is decoded or
// written anew: an answer can carry a new key or a leased password, which stays in bytes
// that are wiped, and a signed part stays byte for byte as it was signed.

// signInFields are the field names under which an answer carries the subject of somebody.
var signInFields = map[string]bool{
	"accepted_by": true, "accountable_owner": true, "acknowledged_by": true, "actioned_by": true, "activated_by": true, "actor": true, "added_by": true, "agreed_by": true, "allowed_by": true, "approved_by": true,
	"approver": true, "approver_subject": true, "approvers": true, "assigned_by": true, "assignee": true,
	"attached_by": true, "by": true, "carried_by": true, "ceremony_approved_by": true, "ceremony_opened_by": true, "closed_by": true, "consent_by": true,
	"created_by": true, "cut_over_by": true, "decided_by": true, "decision_by": true, "declared_by": true,
	"defined_by": true, "disabled_by": true, "enabled_by": true, "ended_by": true, "explained_by": true, "granted_by": true,
	"imported_by": true, "installed_by": true, "issued_by": true, "last_transition_actor": true, "linked_by": true,
	"minted_by": true, "moved_by": true, "notified_approvers": true, "offboarded_by": true, "operator": true,
	"opened_by": true, "operator_id": true, "ownership_verified_by": true, "placed_by": true, "principal": true, "provisioned_by": true,
	"queued_by": true, "recipient_ref": true, "registered_by": true, "released_by": true, "removal_marked_by": true, "removed_by": true,
	"renewed_by": true, "replaced_by": true, "requested_by": true, "requester": true, "requester_subject": true,
	"reset_by": true, "responder": true, "responder_id": true, "retire_approved_by": true, "retired_by": true, "reviewer": true,
	"reviewed_by": true, "reviewer_subject": true, "revocation_requested_by": true, "revoked_by": true, "rolled_back_by": true,
	"saved_by": true, "set_by": true, "set_up_by": true, "standing_approval_principal": true, "started_by": true, "subject": true,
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
	// What is signed gets no name: it stays as it was signed.
	for _, schema := range schemas {
		if schema.signedAsIs {
			visitSchema(schema, schemas, sent, func(*Schema) {})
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
						Description: "A name and address of this person, to help a reader: from their sign-in, their directory or their member record. The ID is the identity. A name that the person entered themselves says so. Present when known and the caller may read people."}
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
		defer held.body.wipe()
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
	body   wipedBuffer
}

func (h *heldResponse) WriteHeader(status int)      { h.status = status }
func (h *heldResponse) Write(b []byte) (int, error) { return h.body.Write(b) }

// wipedBuffer is a growing buffer that wipes what it moves away from.
type wipedBuffer struct{ b []byte }

func (w *wipedBuffer) Write(p []byte) (int, error) {
	if len(p) > math.MaxInt-len(w.b) {
		return 0, bytes.ErrTooLarge
	}
	previous := w.b
	w.b = append(w.b, p...)
	if len(p) > cap(previous)-len(previous) {
		secret.Wipe(previous)
	}
	return len(p), nil
}

func (w *wipedBuffer) Bytes() []byte { return w.b }
func (w *wipedBuffer) wipe()         { secret.Wipe(w.b) }

// namedField is one field of an answer that waits for its name.
type namedField struct {
	at       int    // where the object that holds the field closes
	named    string // the field that the name goes into
	subjects []string
	list     bool
}

// withNames returns body with the names added, or nil when nobody in it has a known name.
// It asks the store once, whatever the number of rows.
func (a *API) withNames(ctx context.Context, tenantID string, schema *Schema, body []byte) ([]byte, error) {
	fields, err := a.personFields(schema, body)
	if err != nil {
		return nil, err
	}
	var subjects []string
	for _, f := range fields {
		for _, subject := range f.subjects {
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
	return withNamesAt(body, fields, names)
}

// withNamesAt writes each known name into the object that asks for it.
func withNamesAt(body []byte, fields []namedField, names map[string]string) ([]byte, error) {
	added := make([][]byte, len(fields))
	size := len(body)
	for i, f := range fields {
		var value any
		known := false
		list := make([]string, len(f.subjects))
		for j, subject := range f.subjects {
			list[j] = names[subject]
			known = known || list[j] != ""
		}
		switch {
		case !known:
			continue
		case f.list:
			value = list
		default:
			value = list[0]
		}
		member, err := json.Marshal(map[string]any{f.named: value})
		if err != nil {
			return nil, err
		}
		// The member alone, after the ones that the object holds.
		added[i] = append([]byte{','}, member[1:len(member)-1]...)
		size += len(added[i])
	}
	// One buffer of the full size: growing it would leave copies behind.
	out := make([]byte, 0, size)
	done := 0
	for i, f := range fields {
		if added[i] == nil {
			continue
		}
		out = append(append(out, body[done:f.at]...), added[i]...)
		done = f.at
	}
	return append(out, body[done:]...), nil
}

// personFields finds, in the order in which their objects close, the fields of body that
// wait for a name. It decodes the keys and the subjects, and no other value.
func (a *API) personFields(schema *Schema, body []byte) ([]namedField, error) {
	if !json.Valid(body) {
		return nil, errors.New("api: the answer is not one JSON value")
	}
	s := &nameScan{a: a, body: body}
	s.value(s.skipSpace(0), []*Schema{schema})
	return s.fields, s.err
}

type nameScan struct {
	a      *API
	body   []byte
	fields []namedField
	err    error
}

func (s *nameScan) skipSpace(i int) int {
	for i < len(s.body) && strings.IndexByte(" \t\r\n", s.body[i]) >= 0 {
		i++
	}
	return i
}

// shapes resolves references and alternatives to the schemas that a value can have.
func (s *nameScan) shapes(in []*Schema) []*Schema {
	var out []*Schema
	var add func(*Schema, int)
	add = func(one *Schema, depth int) {
		if one != nil && one.Ref != "" {
			one = s.a.spec.Components.Schemas[refName(one)]
		}
		if one == nil || one.signedAsIs || depth > 8 {
			return
		}
		out = append(out, one)
		for _, alternative := range one.OneOf {
			add(alternative, depth+1)
		}
	}
	for _, one := range in {
		add(one, 0)
	}
	return out
}

// text is the string that starts at i, and where it ends.
func (s *nameScan) text(i int) (string, int) {
	end := i + 1
	for s.body[end] != '"' {
		if s.body[end] == '\\' {
			end++
		}
		end++
	}
	var out string
	if err := json.Unmarshal(s.body[i:end+1], &out); err != nil {
		s.err = err
	}
	return out, end + 1
}

// skip passes over the value at i without reading it.
func (s *nameScan) skip(i int) int {
	for depth := 0; ; {
		switch s.body[i] {
		case '"':
			for i++; s.body[i] != '"'; i++ {
				if s.body[i] == '\\' {
					i++
				}
			}
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
		i++
		if depth == 0 && (i == len(s.body) || strings.IndexByte(",}] \t\r\n", s.body[i]) >= 0) {
			return i
		}
	}
}

// value walks the value at i, which has one of the given schemas, and returns its end.
func (s *nameScan) value(i int, schemas []*Schema) int {
	shapes := s.shapes(schemas)
	if len(shapes) == 0 || (s.body[i] != '{' && s.body[i] != '[') {
		return s.skip(i)
	}
	if s.body[i] == '[' {
		var items []*Schema
		for _, shape := range shapes {
			items = append(items, shape.Items)
		}
		for i = s.skipSpace(i + 1); s.body[i] != ']'; i = s.skipSpace(i) {
			if s.body[i] == ',' {
				i++
				continue
			}
			i = s.value(i, items)
		}
		return i + 1
	}
	var found []namedField
	var waiting []string // the field that each of found names
	has := map[string]bool{}
	for i = s.skipSpace(i + 1); s.body[i] != '}'; i = s.skipSpace(i) {
		if s.body[i] == ',' {
			i++
			continue
		}
		key, after := s.text(i)
		i = s.skipSpace(s.skipSpace(after) + 1) // past the colon
		has[key] = true
		var inner []*Schema
		for _, shape := range shapes {
			property := shape.Properties[key]
			if property == nil {
				property = shape.AdditionalProperties
			}
			inner = append(inner, property)
			for name, beside := range shape.Properties {
				if beside.namesField == key {
					if f, ok := s.subjects(i, name); ok {
						found, waiting = append(found, f), append(waiting, name)
					}
				}
			}
		}
		i = s.value(i, inner)
	}
	for n, f := range found {
		if !has[waiting[n]] {
			f.at, has[waiting[n]] = i, true
			s.fields = append(s.fields, f)
		}
	}
	return i + 1
}

// subjects reads the string or list of strings at i, which says who did something.
func (s *nameScan) subjects(i int, named string) (namedField, bool) {
	switch s.body[i] {
	case '"':
		subject, _ := s.text(i)
		return namedField{named: named, subjects: []string{subject}}, true
	case '[':
		out := namedField{named: named, list: true}
		if err := json.Unmarshal(s.body[i:s.skip(i)], &out.subjects); err != nil {
			return namedField{}, false
		}
		return out, len(out.subjects) > 0
	}
	return namedField{}, false
}
