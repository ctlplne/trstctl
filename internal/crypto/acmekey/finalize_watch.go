// SPDX-License-Identifier: BUSL-1.1

package acmekey

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// A finalize request can create a certificate. When its answer is the
// authority's own refusal (an RFC 8555 problem that no accepted request
// gets), no certificate was made and the order may be tried again. A lost or
// unclear answer says nothing of the kind.

// finalizeRefusals are the problem types that refuse a finalize request before
// anything is issued. orderNotReady is not one: an order that is already being
// issued answers it too.
var finalizeRefusals = []string{
	"accountDoesNotExist", "badCSR", "badNonce", "badPublicKey", "badSignatureAlgorithm", "caa", "compliance",
	"externalAccountRequired", "malformed", "rateLimited", "rejectedIdentifier", "unauthorized",
	"unsupportedIdentifier", "userActionRequired",
}

type finalizeWatch struct {
	url string

	mu              sync.Mutex
	sent, uncertain bool
}

type finalizeWatchKey struct{}

func watchFinalize(ctx context.Context, url string) (context.Context, *finalizeWatch) {
	watch := &finalizeWatch{url: url}
	return context.WithValue(ctx, finalizeWatchKey{}, watch), watch
}

// refused reports that finalize was asked and that every answer refused it.
func (w *finalizeWatch) refused() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.sent && !w.uncertain
}

type finalizeTransport struct{ next http.RoundTripper }

// watchingFinalize returns client with a transport that reads the answers to a
// watched finalize request. Without a client nothing is read, and an order that fails
// stays uncertain.
func watchingFinalize(client *http.Client) *http.Client {
	if client == nil {
		return nil
	}
	out := *client
	next := out.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	out.Transport = finalizeTransport{next}
	return &out
}

func (t finalizeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	watch, _ := req.Context().Value(finalizeWatchKey{}).(*finalizeWatch)
	if watch == nil || req.Method != http.MethodPost || req.URL.String() != watch.url {
		return t.next.RoundTrip(req)
	}
	resp, err := t.next.RoundTrip(req)
	refusal := err == nil && isFinalizeRefusal(resp)
	watch.mu.Lock()
	defer watch.mu.Unlock()
	watch.sent = true
	watch.uncertain = watch.uncertain || !refusal
	return resp, err
}

// isFinalizeRefusal reads the problem document and puts the body back.
func isFinalizeRefusal(resp *http.Response) bool {
	if resp.StatusCode < http.StatusBadRequest {
		return false
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	var problem struct {
		Type string `json:"type"`
	}
	if err != nil || json.Unmarshal(head, &problem) != nil {
		return false
	}
	name, ok := strings.CutPrefix(problem.Type, "urn:ietf:params:acme:error:")
	return ok && slices.Contains(finalizeRefusals, name)
}
