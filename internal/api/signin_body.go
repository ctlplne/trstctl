// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"runtime"

	"bytes"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/secretjson"
)

// maxSignInBodyBytes bounds a public sign-in body.
const maxSignInBodyBytes = 16 << 10

// SignInPassword is a password as a sign-in request carries it, held in bytes
// so that it can be wiped.
type SignInPassword []byte

// UnmarshalJSON decodes the JSON string into bytes WITHOUT going through a Go
// string, via the shared internal/secretjson decoder (AUD-201 follow-up
// I2/V14+V24).
//
// The obvious implementation — unmarshal into a string, then copy to []byte —
// silently defeats wipe() below. A Go string is immutable, so that copy of the
// password stays on the heap until the GC happens to collect it, and nothing can
// zero it in the meantime (AN-8).
//
// The previous hand-rolled decoder here defeated the wipe a second way: it grew
// its output from a cap-0 slice, so a 100-byte password left a trail of
// abandoned 8/16/32/64-byte prefix arrays on the heap that wipe() can never
// reach — the exact mechanism the Mongo builder fixed with preallocation. It
// had also diverged from secretjson: it accepted unescaped control bytes and
// folded lone or invalid surrogates to U+FFFD, lossy for a bind credential
// (two malformed inputs decoded to the same password bytes). secretjson
// preallocates exactly once, rejects both, and wipes the previous buffer; this
// wrapper keeps only the null case and the API-branded error.
//
// One residual worth naming: raw itself is the decoder's buffer over the request
// body and still holds the password. Wiping that is the HTTP layer's problem,
// not this type's, and it is a mutable []byte, so it remains addressable.
func (p *SignInPassword) UnmarshalJSON(raw []byte) error {
	if len(raw) == 4 && string(raw) == "null" {
		secret.Wipe(*p)
		*p = (*p)[:0]
		return nil
	}
	out, err := secretjson.UnquoteBytes(raw)
	if err != nil {
		return fmt.Errorf("api: password must be a valid JSON string")
	}
	secret.Wipe(*p)
	*p = out
	return nil
}

// Wipe zeroes the password.
func (p SignInPassword) Wipe() {
	for i := range p {
		p[i] = 0
	}
	runtime.KeepAlive(p)
}

// DecodeSignInBody reads a pre-login request that carries a password (M0029): it must be declared
// application/json, which a cross-site form cannot send, and must hold exactly
// one JSON value, so a text/plain form body cannot pass as one.
func DecodeSignInBody(w http.ResponseWriter, r *http.Request, v any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSignInBodyBytes)
	raw, err := io.ReadAll(r.Body)
	defer secret.Wipe(raw)
	if err != nil {
		return err
	}
	if err := oneSpelling(v, raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the request body")
	}
	return nil
}
