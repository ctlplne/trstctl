// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"context"
	"fmt"
	"net/http"
	"time"
	"trstctl.com/trstctl/internal/netsec"
)

// httpOps is an Ops for API-based connectors: it performs HTTP requests through
// a given client and refuses the file, exec, and raw-send operations. The
// client carries the target's TLS trust and authentication (its transport).
type httpOps struct {
	client *http.Client
}

var (
	_ Ops       = (*httpOps)(nil)
	_ Requester = (*httpOps)(nil)
)

// NewHTTPOps returns an Ops (and Requester) that performs HTTP requests via
// client (the default client when nil). It is the production Ops for API
// connectors — F5 BIG-IP and the cloud certificate stores.
func NewHTTPOps(client *http.Client) Ops {
	if client == nil {
		client = netsec.HardenedClient(30 * time.Second)
	}
	return &httpOps{client: client}
}

type noRedirect struct{}

// RequestNoRedirect marks a request whose body or authority is bound to
// exactly one endpoint. The host HTTP client must never follow a redirect.
func RequestNoRedirect(sb Sandbox, req *http.Request) (*http.Response, error) {
	return sb.Request(req.WithContext(context.WithValue(req.Context(), noRedirect{}, true)))
}

// Request performs the HTTP request.
func (h *httpOps) Request(req *http.Request) (*http.Response, error) {
	if stop, _ := req.Context().Value(noRedirect{}).(bool); stop {
		client := *h.client
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		client.Jar = nil
		return client.Do(req)
	}
	return h.client.Do(req)
}

// Send is not supported by an HTTP-only target.
func (h *httpOps) Send(string, []byte) error {
	return fmt.Errorf("connector: HTTP-only target does not support Send")
}

// WriteFile is not supported by an HTTP-only target.
func (h *httpOps) WriteFile(string, []byte) error {
	return fmt.Errorf("connector: HTTP-only target does not support WriteFile")
}

// Exec is not supported by an HTTP-only target.
func (h *httpOps) Exec(string, []string) error {
	return fmt.Errorf("connector: HTTP-only target does not support Exec")
}
