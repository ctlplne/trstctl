// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// C0239: an STS gateway session forwards identity lookups only. AssumeRole and the
// other credential-issuing actions are refused before they reach AWS, whether the
// Action is in the query or the form body.
func TestAWSSTSGatewayForwardsOnlyNonIssuingActions(t *testing.T) {
	capability := localTunnelCapability("sts-action-ticket")
	var forwarded atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		_, _ = io.WriteString(w, "<Response/>")
	}))
	defer upstream.Close()

	for _, tc := range []struct {
		name, method, url, body string
		want                    bool
	}{
		{"caller identity in the form body", http.MethodPost, "http://127.0.0.1:18080/", "Action=GetCallerIdentity&Version=2011-06-15", true},
		{"caller identity in the query", http.MethodPost, "http://127.0.0.1:18080/?Action=GetCallerIdentity&Version=2011-06-15", "", true},
		{"assume role in the form body", http.MethodPost, "http://127.0.0.1:18080/", "Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fx&RoleSessionName=s&Version=2011-06-15", false},
		{"assume role in the query", http.MethodPost, "http://127.0.0.1:18080/?Action=AssumeRole&RoleArn=arn%3Aaws%3Aiam%3A%3A1%3Arole%2Fx", "", false},
		{"assume root", http.MethodPost, "http://127.0.0.1:18080/", "Action=AssumeRoot&Version=2011-06-15", false},
		{"session token", http.MethodPost, "http://127.0.0.1:18080/", "Action=GetSessionToken&Version=2011-06-15", false},
		{"one action allowed and one not", http.MethodPost, "http://127.0.0.1:18080/?Action=GetCallerIdentity", "Action=AssumeRole", false},
		{"no action", http.MethodPost, "http://127.0.0.1:18080/", "Version=2011-06-15", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := forwarded.Load()
			expires := time.Now().Add(time.Hour)
			raw := []byte(`{"access_key_id":"id","secret_access_key":"key","session_token":"token","expiration":"` + expires.UTC().Format(time.RFC3339) + `"}`)
			clientEnd, gatewayEnd := net.Pipe()
			done := make(chan error, 1)
			go func() {
				done <- serveAWS(context.Background(), gatewayEnd, raw, httpUpstream{URL: upstream.URL, TunnelCapability: capability}, "sts", "us-east-1", expires, nil, nil)
			}()
			req, err := http.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "aws-cli/2.0")
			req.Header.Set("X-Amz-Security-Token", capability)
			transport := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return clientEnd, nil }}
			response, err := (&http.Client{Transport: transport}).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = response.Body.Close()
			transport.CloseIdleConnections()
			_ = clientEnd.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("AWS relay did not stop after the client closed")
			}
			if got := forwarded.Load() != before; got != tc.want {
				t.Errorf("forwarded=%v status=%d, want forwarded=%v", got, response.StatusCode, tc.want)
			}
		})
	}
}
