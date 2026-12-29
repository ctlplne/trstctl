// SPDX-License-Identifier: BUSL-1.1

package netsec_test

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/netsec"
)

// The step at which a request stopped is what a person repairs: a name, an address, or the
// trust between the two sides. A request that got its connection has no failed step.
func TestSendTraceNamesTheStepThatFailed(t *testing.T) {
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	secure.Config.ErrorLog = log.New(io.Discard, "", 0)
	defer secure.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "https://" + closed.Addr().String()
	_ = closed.Close()
	// It takes the connection and never answers the handshake.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = silent.Close() }()

	stranger := &http.Client{Transport: &http.Transport{}}
	for _, tc := range []struct {
		name, url string
		client    *http.Client
		want      netsec.SendStep
	}{
		{"a name that does not exist", "https://no-such-host.invalid", stranger, netsec.StepLookup},
		{"an address that refuses", refused, stranger, netsec.StepConnect},
		{"a certificate that the client does not trust", secure.URL, stranger, netsec.StepTLS},
		{"a handshake without an answer", "https://" + silent.Addr().String(), stranger, netsec.StepTLS},
		{"an answer, whatever it says", secure.URL, secure.Client(), netsec.StepNone},
		{"the same connection once more", secure.URL, secure.Client(), netsec.StepNone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, trace := netsec.TraceSend(t.Context())
			client := *tc.client
			client.Timeout = 2 * time.Second
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			if got := trace.FailedStep(); got != tc.want {
				t.Errorf("failed step = %q after %v; want %q", got, err, tc.want)
			}
			if wantErr := tc.want != netsec.StepNone; (err != nil) != wantErr || trace.BeforeSend(err) != wantErr {
				t.Errorf("error %v, before the send %t; want both %t", err, trace.BeforeSend(err), wantErr)
			}
		})
	}
}
