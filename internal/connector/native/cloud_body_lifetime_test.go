// SPDX-License-Identifier: BUSL-1.1

package native

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

type cloudDispatchBodyProbe struct {
	io.Reader
	closes int
}

func (b *cloudDispatchBodyProbe) Close() error { b.closes++; return nil }

type cloudDispatchDenySandbox struct {
	connector.Sandbox
	calls *int
}

func (s cloudDispatchDenySandbox) Request(req *http.Request) (*http.Response, error) {
	(*s.calls)++
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return nil, connector.ErrDenied
}

func TestCloudSandboxClosesUndispatchedBody(t *testing.T) {
	for _, outcome := range []string{"wrong-target", "cancelled", "closed-auth", "exchange-denied"} {
		t.Run(outcome, func(t *testing.T) {
			auth := renewableForTest(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if outcome == "cancelled" {
				cancel()
			}
			if outcome == "closed-auth" {
				auth.Close()
			}
			body := []byte{1, 2, 3, 4, 5, 6, 7, 8}
			defer clear(body)
			probe := &cloudDispatchBodyProbe{Reader: bytes.NewReader(body)}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, auth.origin+auth.prefix+"certificates/public", probe)
			if err != nil {
				t.Fatal("create public cloud request fixture")
			}
			req.Header.Set("Authorization", "Bearer "+cloudHandle)
			if outcome == "wrong-target" {
				req.URL.Host = "refused.invalid"
			}
			calls := 0
			sb := cloudSandbox{auth: auth, Sandbox: cloudDispatchDenySandbox{calls: &calls}}
			if _, err := sb.Request(req); err == nil {
				t.Fatal("cloud refusal unexpectedly succeeded")
			}
			if probe.closes != 1 {
				t.Fatal("undispatched cloud body was not closed exactly once")
			}
			if (calls == 1) != (outcome == "exchange-denied") {
				t.Fatal("cloud refusal reached the wrong stage")
			}
		})
	}
}

type cloudDispatchTransportSandbox struct {
	connector.Sandbox
	request func(*http.Request) (*http.Response, error)
}

func (s cloudDispatchTransportSandbox) Request(req *http.Request) (*http.Response, error) {
	return s.request(req)
}

func TestCloudSandboxLeavesDelegatedBodyWithTransport(t *testing.T) {
	auth := renewableForTest(t)
	publicAccess := []byte{'p', 'u', 'b', 'l', 'i', 'c', '-', 'a', 'c', 'c', 'e', 's', 's'}
	defer clear(publicAccess)
	var err error
	auth.access, err = secret.NewFrom(publicAccess)
	if err != nil {
		t.Fatal("create owned public access fixture")
	}
	auth.renewAt = auth.now().Add(time.Hour)
	body := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	defer clear(body)
	probe := &cloudDispatchBodyProbe{Reader: bytes.NewReader(body)}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, auth.origin+auth.prefix+"certificates/public", probe)
	if err != nil {
		t.Fatal("create public cloud delegated request")
	}
	req.Header.Set("Authorization", "Bearer "+cloudHandle)
	var sent *http.Request
	sb := cloudSandbox{auth: auth, Sandbox: cloudDispatchTransportSandbox{request: func(outgoing *http.Request) (*http.Response, error) {
		sent = outgoing
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
	}}}
	resp, err := sb.Request(req)
	if err != nil || sent == nil {
		t.Fatal("permitted cloud request did not reach transport")
	}
	_ = resp.Body.Close()
	if probe.closes != 0 {
		t.Fatal("cloud closed a delegated transport body before transport completion")
	}
	got, readErr := io.ReadAll(sent.Body)
	if readErr != nil || !bytes.Equal(got, body) {
		t.Fatal("delegated transport body was not readable after cloud return")
	}
	clear(got)
	if sent.Body.Close() != nil || probe.closes != 1 {
		t.Fatal("delegated transport body did not close exactly once")
	}
}
