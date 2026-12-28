// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/ca"
)

// contractCA is an outside CA that can be stopped, or can answer with a status.
type contractCA struct {
	answer atomic.Int32 // 0 issues, -1 gives no connection, else the HTTP status
}

func (c *contractCA) Name() string { return "contract-ca" }

func (c *contractCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	switch status := c.answer.Load(); {
	case status == -1:
		// A port that was just closed: the connection is refused.
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return ca.Certificate{}, err
		}
		address := listener.Addr().String()
		if err := listener.Close(); err != nil {
			return ca.Certificate{}, err
		}
		order, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+address, nil)
		if err != nil {
			return ca.Certificate{}, err
		}
		// The configured CAs are asked through such a client.
		resp, err := (&http.Client{Transport: watchedTransport{http.DefaultTransport}}).Do(order)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			return ca.Certificate{}, io.ErrUnexpectedEOF
		}
		return ca.Certificate{}, err
	case status != 0:
		return ca.Certificate{}, ca.Refusal(int(status), "the account may not order now")
	}
	return testExternalCACertificate(req, "contract-ca")
}

// A CA that is down, busy or refuses the sign-in is told as that, in the same words on the
// identity, the application view, Home and in the mail, and not as a fault of the host.
func TestServedAnOutageOfTheCAIsToldAsOne(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer int32
		want   string
		next   string
	}{
		{"no connection", -1, "No connection to the CA. Nothing listens at this address and port", "attempt is "},
		// The CA has this order: its further attempts do not reach the CA, so none is promised.
		{"too many requests", http.StatusTooManyRequests, "The CA answered HTTP 429: the account may not order now", "the renewal starts again by itself"},
		{"credentials refused", http.StatusUnauthorized, "The CA answered HTTP 401: the account may not order now", "the renewal starts again by itself"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := &contractCA{}
			host := newHealingHost(t, "outage.contract.test", "720h", func(*roleHarness) (string, string) { return "external", upstream.Name() },
				func(d *Deps) { d.ExternalCAs = []ExternalCA{{ID: upstream.Name(), Type: "api-only", CA: upstream}} })
			fingerprint := host.issueFirst()
			upstream.answer.Store(tc.answer)
			host.startRenewal("outage")
			if channel := host.pass("outage"); channel.lastOutcome != transport.JobOutcomeFailed {
				t.Fatalf("the outage did not fail the renewal: %q %q", channel.lastOutcome, channel.lastDetail)
			}
			want := []string{"The certificate authority contract-ca did not issue the certificate. " + tc.want,
				"The host is fine and needs no repair.", "stays in service until", tc.next, "is in time", "external-cas check contract-ca"}
			said := func(where, text string) {
				t.Helper()
				for _, part := range want {
					if !strings.Contains(text, part) {
						t.Errorf("%s does not say %q: %s", where, part, text)
					}
				}
				for _, wrong := range []string{"The host said", "Repair that on the host", "did not receive a signed certificate"} {
					if strings.Contains(text, wrong) {
						t.Errorf("%s blames the host (%q): %s", where, wrong, text)
					}
				}
			}
			read := func(path string) string {
				t.Helper()
				code, body := secretsReq(t, host.servedHarness, http.MethodGet, path, host.token, nil)
				if code != http.StatusOK {
					t.Fatalf("GET %s = %d %s", path, code, body)
				}
				return string(body)
			}
			identity := read("/api/v1/identities/" + host.identityID)
			said("the identity", identity)
			if !strings.Contains(identity, `"unavailable_ca":"contract-ca"`) || !strings.Contains(identity, `"not_signed":true`) {
				t.Errorf("the identity does not name the CA to test: %s", identity)
			}
			said("Home", read("/api/v1/home/attention"))
			said("the application view", read("/api/v1/identities/"+host.identityID+"/application"))
			var mail string
			if err := host.store.WithTenant(t.Context(), host.tenant, func(tx pgx.Tx) error {
				return tx.QueryRow(t.Context(), `SELECT convert_from(payload, 'UTF8')::jsonb ->> 'detail' FROM outbox
					WHERE tenant_id = $1 AND destination = 'notification.renewal_failure' ORDER BY id DESC LIMIT 1`, host.tenant).Scan(&mail)
			}); err != nil {
				t.Fatal(err)
			}
			said("the mail", mail)
			if host.served() != fingerprint {
				t.Error("the outage changed the certificate in service")
			}
		})
	}
}
