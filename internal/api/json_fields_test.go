// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fieldsRequest struct {
	Name   string `json:"name"`
	Limit  int    `json:"limit,omitempty"`
	Nested struct {
		Size int `json:"size"`
	} `json:"nested"`
	hidden string
}

func fieldsBody(body string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
}

// A field the operation does not know ends the request, and the answer says which fields
// it takes. It used to be ignored: "dry_run": true on a revocation revoked.
func TestAnUnknownRequestFieldIsNamedAndRefused(t *testing.T) {
	for _, tc := range []struct{ name, body, want string }{
		{"top level", `{"name":"a","dry_run":true}`, `unknown field "dry_run"; nothing was done. This operation takes: name, limit, nested`},
		{"nested", `{"name":"a","nested":{"size":1,"unit":"kB"}}`, `unknown field "unit"; nothing was done`},
		{"not a field of the struct either", `{"hidden":"x"}`, `unknown field "hidden"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var req fieldsRequest
			err := decodeJSON(fieldsBody(tc.body), &req)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("decode = %v, want %q", err, tc.want)
			}
			if strings.HasSuffix(tc.want, "nothing was done") && strings.Contains(err.Error(), "takes") {
				t.Fatalf("a nested field was answered with the fields of the whole request: %v", err)
			}
		})
	}
	var req fieldsRequest
	if err := decodeJSON(fieldsBody(`{"name":"a","limit":2,"nested":{"size":3}}`), &req); err != nil || req.Name != "a" || req.Limit != 2 || req.Nested.Size != 3 {
		t.Fatalf("a correct request: %+v %v", req, err)
	}
	if req.hidden != "" {
		t.Fatal("an unexported field was read")
	}
	if err := decodeVendorJSON(fieldsBody(`{"name":"a","vendor_extension":{"x":1}}`), &req, defaultRESTJSONBodyLimit); err != nil {
		t.Fatalf("another vendor's body: %v", err)
	}
}

// Reading a resource, editing it and sending all of it back is how an operator changes one,
// so a PUT may carry the fields that only its answer has, and nothing else.
func TestAPutAcceptsItsOwnReadOnlyFields(t *testing.T) {
	put := func(body string) *http.Request {
		r := fieldsBody(body)
		return r.WithContext(context.WithValue(r.Context(), readOnlyFieldsKey{}, func(name string) bool { return name == "id" || name == "created_at" || name == "name" }))
	}
	var req fieldsRequest
	if err := decodeJSON(put(`{"id":"7","name":"a","limit":2,"created_at":"2026-12-23T00:00:00Z"}`), &req); err != nil || req.Name != "a" || req.Limit != 2 {
		t.Fatalf("a resource sent back as it was read: %+v %v", req, err)
	}
	for _, body := range []string{`{"id":"7","name":"a","dry_run":true}`, `{"id":"7","name":"a","nested":{"unit":"kB"}}`} {
		if err := decodeJSON(put(body), &req); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("%s = %v, want the unknown field refused", body, err)
		}
	}
}
