// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/config"
)

// apiExternalCA is a certificate authority reached over an HTTP API that
// honors no idempotency token, like most commercial ones. down refuses the
// connection; lost takes the request and drops the answer.
type apiExternalCA struct {
	*idempotentExternalCA
	client *http.Client
	url    string
	down   atomic.Bool
	lost   atomic.Bool
	orders atomic.Int32
}

func newAPIExternalCA(t *testing.T, id string) *apiExternalCA {
	t.Helper()
	upstream := &apiExternalCA{idempotentExternalCA: newIdempotentExternalCA(id)}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstream.orders.Add(1)
		if upstream.lost.Load() {
			if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	t.Cleanup(server.Close)
	upstream.url = server.URL
	upstream.client = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if upstream.down.Load() {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}}
	return upstream
}

func (c *apiExternalCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	order, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+"/order", http.NoBody)
	if err != nil {
		return ca.Certificate{}, err
	}
	resp, err := c.client.Do(order)
	if err != nil {
		return ca.Certificate{}, err
	}
	_ = resp.Body.Close()
	return c.idempotentExternalCA.Issue(ctx, req)
}

// A CA that cannot be reached for a moment must not end an unattended renewal.
// The job's first attempt never sent the order, so the same job orders the
// certificate once the CA answers. An order whose answer was lost is different:
// the CA may have issued, so the job does not order a second certificate.
func TestExternalCAUnreachableOnceStillIssuesOnTheSameJob(t *testing.T) {
	for _, tc := range []struct {
		name       string
		fail       func(*apiExternalCA, bool)
		wantStatus int
		wantOrders int32
	}{
		{name: "connection-refused", fail: func(c *apiExternalCA, on bool) { c.down.Store(on) }, wantStatus: http.StatusCreated, wantOrders: 1},
		{name: "answer-lost", fail: func(c *apiExternalCA, on bool) { c.lost.Store(on) }, wantStatus: http.StatusBadGateway, wantOrders: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			caID, idemKey := "api-"+tc.name, "unreachable-"+tc.name
			upstream := newAPIExternalCA(t, caID)
			h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
				d.APIOptions = append(d.APIOptions, api.WithInsecureHeaderResolver())
				d.ExternalCAs = []ExternalCA{{ID: caID, Type: "api-only", CA: upstream}}
			})
			startServedExternalCADispatcher(t, h)
			body := externalCAIssueRequestBody(t, "svc."+tc.name+".served.test")
			path := "/api/v1/external-cas/" + caID + "/issue"
			tc.fail(upstream, true)
			if code, raw := doExternalCARequest(t, h, http.MethodPost, path, idemKey, body); code != http.StatusBadGateway {
				t.Fatalf("issue during the outage = %d body=%s, want 502", code, raw)
			}
			tc.fail(upstream, false)
			forceExternalCAOutboxDue(t, h, idemKey+":external-ca:"+caID)
			code, raw := doExternalCARequest(t, h, http.MethodPost, path, idemKey, body)
			if code != tc.wantStatus {
				t.Fatalf("the same job after the outage = %d body=%s, want %d", code, raw, tc.wantStatus)
			}
			if got := upstream.orders.Load(); got != tc.wantOrders {
				t.Fatalf("the CA received %d orders, want %d", got, tc.wantOrders)
			}
		})
	}
}
