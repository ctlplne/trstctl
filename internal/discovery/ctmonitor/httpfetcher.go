// SPDX-License-Identifier: BUSL-1.1

package ctmonitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/netsec"
)

// maxCTResponse caps a single CT response body to keep a hostile or buggy log
// from exhausting memory.
const maxCTResponse = 64 << 20 // 64 MiB

// maxCTSTHResponse caps a get-sth body (N0167): a tree head is a few hundred
// bytes.
const maxCTSTHResponse = 64 << 10

// ctEntryBudget is the response budget per requested entry (N0167); real logs
// serve a certificate and its chain in well under this.
const ctEntryBudget = 128 << 10

// httpFetcher is the production Fetcher: it speaks RFC 6962 over HTTP and parses
// responses through the crypto boundary (ctlog).
type httpFetcher struct {
	client *http.Client
}

// NewHTTPFetcher returns a Fetcher that polls real CT logs over HTTP through the
// SSRF-safe client (SEC-005). The log URL is tenant-supplied — it arrives from a
// discovery source config and is persisted by RegisterCTLog — so the fetcher must
// not be able to dial loopback, link-local (169.254.169.254), or RFC-1918 targets.
// Tests that poll a loopback CT log server pass netsec.InsecureLoopbackClient to
// NewHTTPFetcherWithClient instead.
func NewHTTPFetcher() Fetcher {
	return &httpFetcher{client: netsec.SafeClient(30 * time.Second)}
}

// NewHTTPFetcherWithClient returns a Fetcher that uses the caller's HTTP client.
// Served composition uses this to enforce the same SSRF-safe client policy as other
// operator-supplied outbound endpoints, while tests inject loopback-capable clients.
func NewHTTPFetcherWithClient(client *http.Client) Fetcher {
	if client == nil {
		client = netsec.SafeClient(30 * time.Second)
	}
	return &httpFetcher{client: client}
}

// TreeSize fetches the signed tree head and returns the log's entry count.
func (f *httpFetcher) TreeSize(ctx context.Context, logURL string) (int64, error) {
	body, err := f.get(ctx, logURL, "/ct/v1/get-sth", nil, maxCTSTHResponse)
	if err != nil {
		return 0, err
	}
	sth, err := ctlog.ParseSTH(body)
	if err != nil {
		return 0, errCTMalformed
	}
	return sth.TreeSize, nil
}

// Entries fetches and parses the log entries in [start, end). RFC 6962's
// get-entries end bound is inclusive, so the request asks for end-1.
func (f *httpFetcher) Entries(ctx context.Context, logURL string, start, end int64) ([]ctlog.Entry, error) {
	if end <= start {
		return nil, nil
	}
	q := url.Values{}
	q.Set("start", strconv.FormatInt(start, 10))
	q.Set("end", strconv.FormatInt(end-1, 10))
	limit := int64(maxCTResponse)
	if window := (end-start)*ctEntryBudget + 64<<10; window > 0 && window < limit {
		limit = window
	}
	body, err := f.get(ctx, logURL, "/ct/v1/get-entries", q, limit)
	if err != nil {
		return nil, err
	}
	// N0167: a window of end-start entries is all that is decoded; one entry
	// the parser cannot read is passed over (N0164).
	entries, err := ctlog.ParseEntriesWindow(start, body, int(end-start)) // #nosec G115 -- end-start is at most the monitor's MaxBatch
	if err != nil {
		return nil, errCTMalformed
	}
	return entries, nil
}

// errCTMalformed is a log reply that is not a CT document. Failure text is
// kept to a closed set (M0046): a tenant who points a log URL at an internal
// name must not read resolver or transport detail back from a run result.
var errCTMalformed = errors.New("ctmonitor: malformed_response")

func classifyCTFetchError(path string, err error) error {
	var dnsErr *net.DNSError
	reason := "unreachable"
	switch {
	case errors.Is(err, netsec.ErrSSRFBlocked):
		reason = "blocked_by_egress_policy"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		reason = "timeout"
	case errors.As(err, &dnsErr):
		reason = "dns_failed"
	case strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "tls:"):
		reason = "tls_failed"
	}
	return fmt.Errorf("ctmonitor: GET %s: %s", path, reason)
}

func (f *httpFetcher) get(ctx context.Context, base, path string, q url.Values, limit int64) ([]byte, error) {
	u := strings.TrimRight(base, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("ctmonitor: build request: %w", err)
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, classifyCTFetchError(path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ctmonitor: GET %s: http_status_%d", path, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, classifyCTFetchError(path, err)
	}
	if int64(len(body)) > limit {
		return nil, errCTMalformed
	}
	return body, nil
}
