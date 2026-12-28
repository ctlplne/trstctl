// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/inputtext"
)

// decodeJSON reads a request of trstctl's own API. It refuses a field v does not have.
func decodeJSON(r *http.Request, v any) error {
	return decodeJSONWithLimit(r, v, defaultRESTJSONBodyLimit)
}

func decodeJSONWithLimit(r *http.Request, v any, limit int64) error {
	return decodeJSONWithLimitOptions(r, v, limit, true)
}

func decodeJSONWithLimitOptions(r *http.Request, v any, limit int64, strict bool) error {
	return decodeJSONWithLimitOptionsEmpty(r, v, limit, strict, false)
}

// decodeOptionalJSON keeps the same size limit and malformed-body checks as
// decodeJSON, but accepts a truly empty wire body for optional request bodies.
func decodeOptionalJSON(r *http.Request, v any) error {
	return decodeJSONWithLimitOptionsEmpty(r, v, defaultRESTJSONBodyLimit, true, true)
}

func decodeJSONWithLimitOptionsEmpty(r *http.Request, v any, limit int64, strict, allowEmpty bool) error {
	if r.Body == nil {
		if allowEmpty {
			return nil
		}
		return errStatus(http.StatusBadRequest, "request body is required")
	}
	if limit <= 0 {
		limit = defaultRESTJSONBodyLimit
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error())
	}
	defer secret.Wipe(body)
	if int64(len(body)) > limit {
		return errStatus(http.StatusRequestEntityTooLarge, fmt.Sprintf("JSON request body too large; maximum is %d bytes", limit))
	}
	if allowEmpty && len(body) == 0 {
		return nil
	}
	if !utf8.Valid(body) {
		return errStatus(http.StatusBadRequest, "JSON body must be valid UTF-8")
	}
	if err := inputtext.ValidateJSONStrings(body); err != nil {
		return errStatus(http.StatusBadRequest, "JSON body contains unsafe text: "+err.Error())
	}
	// Before anything is made of the request: of a field that stands twice, a reader of the
	// decoded document sees the second copy, and encoding/json adds it to the first.
	if err := oneSpelling(v, body); err != nil {
		return errStatus(http.StatusBadRequest, "invalid JSON body: "+err.Error())
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if strict {
		dec.DisallowUnknownFields()
	}
	err = dec.Decode(v)
	if name, unknown := unknownJSONField(err); unknown {
		err = refuseUnknownField(r.Context(), body, v, name)
	}
	if err != nil {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
	}
	var extra json.RawMessage
	err = dec.Decode(&extra)
	if err == nil {
		return errStatus(http.StatusBadRequest, "invalid JSON body: multiple JSON values are not allowed")
	}
	if !errors.Is(err, io.EOF) {
		return errStatus(http.StatusBadRequest, fmt.Sprintf("invalid JSON body: %v", err))
	}
	return nil
}

// freeKeyRequest is a request with members whose keys are the sender's own names, such as
// the names of secrets. Below them two keys in different letter case are two entries.
type freeKeyRequest interface{ freeKeys() []string }

// otherSenderDocument is a document of another program that carries its names at any depth,
// such as the labels of a cluster object.
type otherSenderDocument interface{ namesOfItsOwn() }

// oneSpelling refuses a request in which a field stands twice. What is not JSON is left to
// the decoder, which says what is wrong with it.
func oneSpelling(v any, body []byte) error {
	var err error
	switch document := v.(type) {
	case otherSenderDocument:
		err = inputtext.OneKey(body)
	case freeKeyRequest:
		err = inputtext.OneSpelling(body, document.freeKeys()...)
	default:
		err = inputtext.OneSpelling(body)
	}
	if errors.Is(err, inputtext.ErrSecondSpelling) {
		return err
	}
	return nil
}

// readOneSpelling reads at most limit bytes of a body for a handler with a decoder of its
// own and refuses a field that stands twice in it. The caller wipes what it gets.
func readOneSpelling(body io.Reader, v any, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(body, limit))
	if err == nil {
		err = oneSpelling(v, raw)
	}
	return raw, err
}

// decodeStrictRaw decodes a body that a handler read whole first, to look for inline
// secrets or to see which fields were written. It refuses a field v does not have, as
// decodeJSON does: encoding/json ignores DisallowUnknownFields for a raw message.
func decodeStrictRaw(ctx context.Context, raw []byte, v any) error {
	if err := oneSpelling(v, raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if name, unknown := unknownJSONField(err); unknown {
		return refuseUnknownField(ctx, raw, v, name)
	}
	return err
}

func jsonBodyStringField(r *http.Request, field string) (string, error) {
	if r.Body == nil {
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, defaultRESTJSONBodyLimit+1))
	_ = r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err != nil {
		return "", errStatus(http.StatusBadRequest, "invalid JSON body")
	}
	if len(body) == 0 {
		return "", nil
	}
	if len(body) > defaultRESTJSONBodyLimit {
		return "", errStatus(http.StatusRequestEntityTooLarge, "request body too large")
	}
	// Decode the top-level keys in wire order. A map silently loses repeated
	// keys, while a struct accepts case variants and lets the last one win.
	// Refuse both so the profile used for admission is exactly the value the
	// handler's ordinary struct decode will act on.
	dec := json.NewDecoder(bytes.NewReader(body))
	opening, err := dec.Token()
	if err != nil || opening != json.Delim('{') {
		return "", errStatus(http.StatusBadRequest, "invalid JSON body")
	}
	var value string
	seen := false
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return "", errStatus(http.StatusBadRequest, "invalid JSON body")
		}
		key, ok := keyToken.(string)
		if !ok {
			return "", errStatus(http.StatusBadRequest, "invalid JSON body")
		}
		if strings.EqualFold(key, field) && (key != field || seen) {
			return "", errStatus(http.StatusBadRequest, field+" must appear exactly once with canonical spelling")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", errStatus(http.StatusBadRequest, "invalid JSON body")
		}
		if key == field {
			seen = true
			if err := json.Unmarshal(raw, &value); err != nil {
				return "", errStatus(http.StatusBadRequest, field+" must be a string")
			}
		}
	}
	closing, err := dec.Token()
	if err != nil || closing != json.Delim('}') {
		return "", errStatus(http.StatusBadRequest, "invalid JSON body")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return "", errStatus(http.StatusBadRequest, "invalid JSON body")
	}
	return strings.TrimSpace(value), nil
}
