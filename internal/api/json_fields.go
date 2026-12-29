// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// A request field that its operation does not know ends the request before the operation
// starts. Such a field used to be ignored: a revocation sent with "dry_run": true revoked,
// and a misspelled setting kept its default, both without a word.
//
// One case is no mistake. An operator reads a resource, edits it and sends all of it back
// with PUT, so the fields that only the answer has (id, created_at, status) are dropped.
// Nor is it one to send the answer of a first step to the second, see stepAfterAnswer.
//
// Another is a field that released clients of ours send although their operation has no use
// for it. An upgrade of the control plane must not stop them, so its route names the field.

type readOnlyFieldsKey struct{}

// stepAfterAnswer names the operations that carry out what an earlier one reviewed or had
// approved, with the answers of that one. Such an answer holds all that the second step asks
// for, so an operator saves it to a file and sends the file, as the runbooks do.
var stepAfterAnswer = map[string][]string{
	"requestSSHTrustFleetApproval": {"SSHTrustFleetPreview"},
	"startSSHTrustFleet":           {"SSHTrustFleetApproval"},
	"revealPAMCheckout":            {"PAMCheckoutReview"},
	"executeADCSDecision":          {"ADCSDecisionApproval"},
	"executeMDMCheckIn":            {"MDMCheckInApproval", "MDMCheckInWaveApproval"},
	"rotateStaticSecret":           {"SecretRotationPreview"},
	"syncSecret":                   {"SecretSyncPreview"},
	"createMDMSCEPPolicy":          {"MDMSCEPPolicyPreview"},
	"modernizeADCSTemplate":        {"ADCSModernizePlan"},
}

// acceptAnswerFields lets a request carry the fields of these answers.
func (a *API) acceptAnswerFields(schemas []string, next http.HandlerFunc) http.HandlerFunc {
	return dropFields(func(name string) bool {
		return slices.ContainsFunc(schemas, func(answer string) bool {
			schema := a.spec.Components.Schemas[answer]
			return schema != nil && schema.Properties[name] != nil
		})
	}, next)
}

// dropFields has the operation go on without the top-level fields that drop names.
func dropFields(drop func(name string) bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		both := drop
		if outer, ok := r.Context().Value(readOnlyFieldsKey{}).(func(string) bool); ok && outer != nil {
			both = func(name string) bool { return outer(name) || drop(name) }
		}
		next(w, r.WithContext(context.WithValue(r.Context(), readOnlyFieldsKey{}, both)))
	}
}

// decodeVendorJSON reads a body that another vendor's client or webhook defines. It may
// carry fields trstctl has no use for, today or after the vendor's next release.
func decodeVendorJSON(r *http.Request, v any, limit int64) error {
	return decodeJSONWithLimitOptions(r, v, limit, false)
}

// refuseUnknownField names the field that kept the first value of body out of v and what v
// takes instead. It returns nil after it filled v without the fields a PUT may carry.
func refuseUnknownField(ctx context.Context, body []byte, v any, unknown string) error {
	known := jsonFieldNames(v)
	var fields map[string]json.RawMessage
	defer func() {
		for _, value := range fields {
			secret.Wipe(value)
		}
	}()
	topLevel := json.NewDecoder(bytes.NewReader(body)).Decode(&fields) == nil && fields[unknown] != nil
	if readOnly, _ := ctx.Value(readOnlyFieldsKey{}).(func(string) bool); topLevel && readOnly != nil {
		dropped := false
		for name, value := range fields {
			if readOnly(name) && !slices.ContainsFunc(known, func(k string) bool { return strings.EqualFold(k, name) }) {
				secret.Wipe(value)
				delete(fields, name)
				dropped = true
			}
		}
		if dropped {
			rest, err := json.Marshal(fields)
			if err != nil {
				return err
			}
			defer secret.Wipe(rest)
			reflect.ValueOf(v).Elem().SetZero()
			dec := json.NewDecoder(bytes.NewReader(rest))
			dec.DisallowUnknownFields()
			err = dec.Decode(v)
			if name, still := unknownJSONField(err); still {
				return refuseUnknownField(context.WithValue(ctx, readOnlyFieldsKey{}, nil), rest, v, name)
			}
			return err
		}
	}
	if !topLevel || len(known) == 0 {
		return fmt.Errorf("unknown field %q; nothing was done", unknown)
	}
	return fmt.Errorf("unknown field %q; nothing was done. This operation takes: %s", unknown, strings.Join(known, ", "))
}

// unknownJSONField reads the field name from encoding/json's error, which has no type.
func unknownJSONField(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	quoted, found := strings.CutPrefix(err.Error(), "json: unknown field ")
	if !found {
		return "", false
	}
	name, unquoteErr := strconv.Unquote(quoted)
	return name, unquoteErr == nil
}

// jsonFieldNames lists the top-level fields a struct reads, in their order.
func jsonFieldNames(v any) []string {
	t := reflect.TypeOf(v)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	var names []string
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case name == "-":
		case f.Anonymous && name == "":
			names = append(names, jsonFieldNames(reflect.New(f.Type).Interface())...)
		case !f.IsExported():
		case name == "":
			names = append(names, f.Name)
		default:
			names = append(names, name)
		}
	}
	return names
}
