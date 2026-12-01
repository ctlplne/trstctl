// SPDX-License-Identifier: BUSL-1.1

package enrollproxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/enrollproxy"
)

type brokenEnrollmentBody struct{}

func (brokenEnrollmentBody) Read(p []byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (brokenEnrollmentBody) Close() error               { return nil }

type enrollmentRoundTrip func(*http.Request) (*http.Response, error)

func (f enrollmentRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func enrollmentResponse(r *http.Request) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}
}

func TestClientAbortDoesNotPoisonUpstreamHealth(t *testing.T) {
	for _, tc := range []struct {
		name    string
		request func() *http.Request
		want    int
	}{
		{name: "cancelled context", request: func() *http.Request {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return httptest.NewRequest(http.MethodPost, "http://relay.local/acme/new-order", nil).WithContext(ctx)
		}},
		{name: "broken inbound body", request: func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://relay.local/acme/new-order", nil)
			r.Body = brokenEnrollmentBody{}
			return r
		}, want: http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := newUpstream(t)
			pool, err := enrollproxy.NewPool([]string{up.srv.URL, up.srv.URL}, up.srv.Client(), time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			pool.ServeHTTP(rec, tc.request())
			if tc.want != 0 && rec.Code != tc.want {
				t.Fatalf("client failure status = %d, want %d", rec.Code, tc.want)
			}
			if h := pool.Health(); h.Failures != 0 || h.Unhealthy != 0 || !h.LastFailoverAt.IsZero() {
				t.Fatalf("client failure became an upstream outage: %+v", h)
			}
			good := httptest.NewRecorder()
			pool.ServeHTTP(good, httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil))
			if good.Code != http.StatusCreated {
				t.Fatalf("next honest request = %d, want 201", good.Code)
			}
		})
	}
}

func TestFailoverReplaysCompleteSignedBody(t *testing.T) {
	const signed = `{"protected":"header","payload":"data","signature":"sig"}`
	var calls, received int
	client := &http.Client{Transport: enrollmentRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		if calls == 1 {
			return nil, errors.New("upstream connection reset after body")
		}
		if string(body) == signed {
			received++
		}
		return enrollmentResponse(r), nil
	})}
	pool, err := enrollproxy.NewPool([]string{"https://cp-a.example", "https://cp-b.example"}, client, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://relay.local/acme/new-order", strings.NewReader(signed)))
	if rec.Code != http.StatusOK || calls != 2 || received != 1 {
		t.Fatalf("failover status=%d attempts=%d complete replays=%d", rec.Code, calls, received)
	}
}

func TestAllCoolingUpstreamsStillProbeForRecovery(t *testing.T) {
	var calls int
	client := &http.Client{Transport: enrollmentRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("upstream restart")
		}
		return enrollmentResponse(r), nil
	})}
	pool, err := enrollproxy.NewPool([]string{"https://cp-a.example"}, client, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	first := httptest.NewRecorder()
	pool.ServeHTTP(first, httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil))
	second := httptest.NewRecorder()
	pool.ServeHTTP(second, httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil))
	if first.Code != http.StatusServiceUnavailable || second.Code != http.StatusOK || calls != 2 {
		t.Fatalf("recovery status=%d then %d, upstream attempts=%d", first.Code, second.Code, calls)
	}
	if h := pool.Health(); h.Unhealthy != 0 || h.Healthy != 1 {
		t.Fatalf("successful probe did not restore health: %+v", h)
	}
}

func TestResetSocketMidBodyDoesNotTakeDownEnrollment(t *testing.T) {
	up := newUpstream(t)
	pool, err := enrollproxy.NewPool([]string{up.srv.URL, up.srv.URL}, up.srv.Client(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	aborted := make(chan struct{})
	started := make(chan struct{})
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			close(started)
		}
		pool.ServeHTTP(w, r)
		if r.Method == http.MethodPost {
			close(aborted)
		}
	}))
	defer front.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST /acme/new-order HTTP/1.1\r\nHost: relay.local\r\nContent-Length: 100000\r\n\r\nabc"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		_ = conn.Close()
		t.Fatal("relay did not receive the partial enrollment request")
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetLinger(0)
	}
	_ = conn.Close()
	select {
	case <-aborted:
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not finish the aborted request")
	}
	if h := pool.Health(); h.Failures != 0 || h.Unhealthy != 0 || !h.LastFailoverAt.IsZero() {
		t.Fatalf("reset client socket poisoned upstream health: %+v", h)
	}
	resp, err := http.Get(front.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("honest enrollment after abort = %d, want 201", resp.StatusCode)
	}
}

func TestOversizeEnrollmentBodyIsRejectedBeforeForwarding(t *testing.T) {
	up := newUpstream(t)
	pool, err := enrollproxy.NewPool([]string{up.srv.URL}, up.srv.Client(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://relay.local/acme/new-order", strings.NewReader(strings.Repeat("x", (4<<20)+1))))
	if rec.Code != http.StatusRequestEntityTooLarge || up.gotPath != "" {
		t.Fatalf("oversize status=%d upstream path=%q, want local 413", rec.Code, up.gotPath)
	}
}

// The relay proxies enrollment and decides nothing (epic A4).
//
// The relay sits inside the customer's network — which is exactly where an
// attacker with a foothold already is. So the properties that matter are all
// about what this proxy does NOT do: it does not speak with its own identity, it
// does not interpret a protocol body, and it does not open a path to anything
// but the enrollment endpoints.

// upstream is a stand-in control plane that records what reached it.
type upstream struct {
	srv     *httptest.Server
	gotPath string
	gotAuth []string
	gotBody string
	gotHdrs http.Header
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.gotPath = r.URL.Path
		u.gotAuth = r.Header.Values("Authorization")
		u.gotHdrs = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		u.gotBody = string(body)
		w.Header().Set("Replay-Nonce", "upstream-nonce")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"status":"valid"}`))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func newProxy(t *testing.T, up *upstream) *httptest.Server {
	t.Helper()
	client := up.srv.Client()
	p, err := enrollproxy.NewWithPublicURL(up.srv.URL, "https://enrol.segment.test", client)
	if err != nil {
		t.Fatalf("build proxy: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv
}

// An enrollment request reaches the control plane unchanged.
func TestAnEnrolmentRequestReachesTheControlPlaneUnaltered(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	proxy := newProxy(t, up)

	body := `{"protected":"eyJhbGciOiJFUzI1NiJ9","payload":"e30","signature":"sig"}`
	req, err := http.NewRequest(http.MethodPost, proxy.URL+"/acme/new-order", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/jose+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("proxied request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if up.gotPath != "/acme/new-order" {
		t.Errorf("upstream saw path %q, want /acme/new-order", up.gotPath)
	}
	// The JWS body must arrive byte-identical: it is SIGNED, and a proxy that
	// reformatted it would invalidate every request it forwarded.
	if up.gotBody != body {
		t.Errorf("the signed body was altered in transit:\n got %q\nwant %q", up.gotBody, body)
	}
	if got := up.gotHdrs.Get("Content-Type"); got != "application/jose+json" {
		t.Errorf("content type = %q; a protocol client's content negotiation must survive", got)
	}
	// And the response comes back whole, including protocol headers a client
	// depends on.
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("status = %d, want 201", resp.StatusCode)
	}
	if resp.Header.Get("Replay-Nonce") != "upstream-nonce" {
		t.Error("the ACME replay nonce did not survive the proxy; a client cannot make its " +
			"next request without it")
	}
}

// A stock ACME client follows the absolute URLs returned by /directory. The
// control plane therefore has to see the relay's stable public authority while
// the TCP connection still goes to the operator-configured control-plane host.
// If these two names are conflated, the second stock-client request leaves the
// dark segment and dials the control plane directly.
func TestThePublicRelayAuthoritySurvivesTheControlPlaneHop(t *testing.T) {
	t.Parallel()
	var gotHost string
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_ = json.NewEncoder(w).Encode(map[string]string{"newNonce": "https://" + r.Host + "/acme/new-nonce"})
	}))
	defer up.Close()

	proxy, err := enrollproxy.NewWithPublicURL(up.URL, "https://enrol.plant-7.example", up.Client())
	if err != nil {
		t.Fatalf("build public relay proxy: %v", err)
	}
	front := httptest.NewServer(proxy)
	defer front.Close()

	resp, err := http.Get(front.URL + "/directory")
	if err != nil {
		t.Fatalf("discover through relay: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if gotHost != "enrol.plant-7.example" {
		t.Fatalf("control plane authority = %q, want stable public relay authority", gotHost)
	}
	if !strings.Contains(string(body), "https://enrol.plant-7.example/acme/new-nonce") {
		t.Fatalf("directory escaped the relay: %s", body)
	}
}

func TestPublicRelayURLMustBeAStableHTTPSAuthority(t *testing.T) {
	t.Parallel()
	for _, publicURL := range []string{
		"",
		"http://enrol.plant-7.example",
		"https://",
		"https://user@enrol.plant-7.example",
		"https://enrol.plant-7.example/a/path",
		"https://enrol.plant-7.example?query=1",
	} {
		if _, err := enrollproxy.NewWithPublicURL("https://control-plane.example", publicURL, http.DefaultClient); err == nil {
			t.Errorf("accepted unsafe public relay URL %q", publicURL)
		}
	}
}

// THE property: the relay does not speak with its own identity.
//
// The relay holds an mTLS credential the control plane trusts. If the proxy
// attached it, every device in the segment would enroll with the relay's
// authority — so a device that should only be able to request its own
// certificate could request any of them. A compromised sensor would become a CA
// client.
func TestTheProxyDoesNotAddItsOwnCredential(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	proxy := newProxy(t, up)

	// A client that presents NOTHING must arrive presenting nothing.
	resp, err := http.Get(proxy.URL + "/directory")
	if err != nil {
		t.Fatalf("proxied request: %v", err)
	}
	_ = resp.Body.Close()

	if len(up.gotAuth) != 0 {
		t.Fatalf("the proxy attached an Authorization header (%v) the client never sent; every "+
			"device in the segment would then enroll with the relay's authority", up.gotAuth)
	}
	for _, header := range []string{"X-Trstctl-Agent", "X-Agent-Identity", "Proxy-Authorization"} {
		if up.gotHdrs.Get(header) != "" {
			t.Errorf("the proxy asserted identity through %s", header)
		}
	}
}

// A client's own credential passes through untouched.
func TestAClientsOwnCredentialSurvives(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	proxy := newProxy(t, up)

	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/.well-known/est/cacerts", nil)
	req.Header.Set("Authorization", "Basic ZGV2aWNlOnBhc3M=")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if len(up.gotAuth) != 1 || up.gotAuth[0] != "Basic ZGV2aWNlOnBhc3M=" {
		t.Fatalf("the client's own credential did not reach the control plane: %v", up.gotAuth)
	}
}

// The proxy is not a tunnel to the API.
//
// A segment that could reach /api/v1 through a relay would hold the control
// plane's whole administrative surface — a far larger grant than "devices here
// can enroll", and one nobody would have knowingly given.
func TestTheProxyIsNotATunnelToTheAPI(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	proxy := newProxy(t, up)

	for _, path := range []string{
		"/api/v1/certificates",
		"/api/v1/issuers",
		"/healthz",
		"/metrics",
		"/acme-but-not-really",
		"/../api/v1/certificates",
	} {
		resp, err := http.Get(proxy.URL + path)
		if err != nil {
			continue // a malformed path the client library refuses is also fine
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("path %q was proxied (status %d); the relay must forward enrollment "+
				"protocols and nothing else", path, resp.StatusCode)
		}
	}
	if up.gotPath != "" {
		t.Errorf("a non-protocol path reached the control plane: %q", up.gotPath)
	}
}

// A plaintext upstream is refused.
//
// The proxied traffic carries CSRs and, for SCEP, the challenge password. A
// plaintext hop would put both on a wire inside the network this relay exists
// because nobody trusts.
func TestAPlaintextUpstreamIsRefused(t *testing.T) {
	t.Parallel()
	for _, upstream := range []string{
		"http://control-plane.internal",
		"https://",
		"https://relay-user:secret@control-plane.internal",
		"https://control-plane.internal/base",
		"https://control-plane.internal?credential=secret",
	} {
		if _, err := enrollproxy.New(upstream, nil); err == nil {
			t.Errorf("unsafe upstream %q was accepted", upstream)
		}
	}
}

// Hop-by-hop headers are stripped in both directions.
func TestHopByHopHeadersAreStripped(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	proxy := newProxy(t, up)

	req, _ := http.NewRequest(http.MethodGet, proxy.URL+"/directory", nil)
	req.Header.Set("Proxy-Authorization", "Basic c25lYWt5")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	if up.gotHdrs.Get("Proxy-Authorization") != "" {
		t.Error("a hop-by-hop credential was forwarded upstream")
	}
}

// The paths this proxy serves are exactly the enrollment protocols.
func TestProxiedPathsAreTheEnrolmentProtocolsAndNothingElse(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		"/directory", "/acme/new-order", "/.well-known/est/simpleenroll",
		"/scep", "/scep?operation=PKIOperation", "/cmp",
	} {
		if !enrollproxy.Proxied(path) {
			t.Errorf("%q is an enrollment path and is not proxied", path)
		}
	}
	for _, path := range []string{
		"/api/v1/certificates", "/", "/healthz", "/metrics", "/ssh/", "/tsa",
	} {
		if enrollproxy.Proxied(path) {
			t.Errorf("%q is not an enrollment path and would be proxied", path)
		}
	}
}

// Killing the primary mid-flow: the client's next attempt succeeds (epic A4).
//
// The acceptance criterion. It works because the proxy is stateless — an ACME
// order lives in the control plane, not in a relay — so a client whose endpoint
// dies simply retries and the order is still there. Failover is a routing
// problem here rather than a replication one, and that was a design choice worth
// paying for.
func TestKillingThePrimaryEndpointLetsTheNextAttemptSucceed(t *testing.T) {
	t.Parallel()
	primary := newUpstream(t)
	secondary := newUpstream(t)

	pool, err := enrollproxy.NewPool(
		[]string{primary.srv.URL, secondary.srv.URL}, primary.srv.Client(), time.Second)
	if err != nil {
		t.Fatalf("build pool: %v", err)
	}
	front := httptest.NewServer(pool)
	defer front.Close()

	// The first request goes to the first endpoint and advances the rotation, so
	// the SECOND request is the one aimed at `secondary`. Killing that one is
	// what forces a real failover rather than letting round-robin happen to
	// pick a live endpoint — which is how this test passed for the wrong reason
	// until a mutation showed it did.
	resp, err := http.Get(front.URL + "/directory")
	if err != nil {
		t.Fatalf("first request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first request status = %d, want 201", resp.StatusCode)
	}
	if primary.gotPath != "/directory" {
		t.Fatalf("the rotation did not start where this test assumes; primary saw %q", primary.gotPath)
	}

	// The endpoint the next request is aimed at dies mid-flow.
	secondary.srv.Close()

	// The client simply tries again — which is what a certbot or sscep does —
	// and it must succeed, through the endpoint that is still there.
	resp, err = http.Get(front.URL + "/acme/new-order")
	if err != nil {
		t.Fatalf("request after the primary died: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("after losing an endpoint the client got %d (%s); a segment with two relays "+
			"must survive losing one, or the second one is decoration", resp.StatusCode, body)
	}
	if primary.gotPath != "/acme/new-order" {
		t.Errorf("the surviving endpoint never saw the failed-over request; it saw %q",
			primary.gotPath)
	}
	if h := pool.Health(); h.Unhealthy != 1 || h.Failures != 1 || h.Forwarded != 2 ||
		h.LastForwardedAt.IsZero() || h.LastFailoverAt.IsZero() {
		t.Errorf("health after endpoint loss = %+v, want one failed endpoint, two completed requests, and durable activity times", h)
	}
}

// A 5xx FROM the control plane is an answer, not a reason to fail over.
//
// Retrying elsewhere would ask a second endpoint the same question, get the same
// refusal, and make a real error look like a flapping relay — while hiding the
// control plane's actual response from the client that needs to see it.
func TestAControlPlaneErrorIsNotTreatedAsAFailover(t *testing.T) {
	t.Parallel()
	for _, responseCode := range []int{http.StatusInternalServerError, http.StatusBadGateway} {
		responseCode := responseCode
		t.Run(http.StatusText(responseCode), func(t *testing.T) {
			t.Parallel()
			refusing := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(responseCode)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:serverInternal"}`))
			}))
			defer refusing.Close()

			pool, err := enrollproxy.NewPool([]string{refusing.URL}, refusing.Client(), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			front := httptest.NewServer(pool)
			defer front.Close()

			resp, err := http.Get(front.URL + "/directory")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			if resp.StatusCode != responseCode {
				t.Errorf("status = %d, want the control plane's own %d response", resp.StatusCode, responseCode)
			}
			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), "acme:error") {
				t.Errorf("the control plane's problem document did not reach the client: %s", body)
			}
			if h := pool.Health(); h.Unhealthy != 0 {
				t.Errorf("a control-plane error marked %d endpoints unhealthy; only a transport failure should", h.Unhealthy)
			}
		})
	}
}

func TestPoolRefusalsAreDurableHealthEvidence(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	pool, err := enrollproxy.NewPool([]string{up.srv.URL}, up.srv.Client(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://relay.local/api/v1/certificates", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("administrative path status = %d, want 404", rec.Code)
	}
	if got := pool.Health().Refused; got != 1 {
		t.Fatalf("durable refused count = %d, want 1", got)
	}
}

func TestConfiguredEndpointStartsUnverifiedRatherThanFabricatedHealthy(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	pool, err := enrollproxy.NewPool([]string{up.srv.URL}, up.srv.Client(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if health := pool.Health(); health.Healthy != 0 || health.Unhealthy != 0 || health.Unknown != 1 {
		t.Fatalf("health before any response = %+v, want one unverified endpoint", health)
	}
	traversal := httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil)
	traversal.URL.Path = "/acme/../api/v1/certificates"
	pool.ServeHTTP(httptest.NewRecorder(), traversal)
	if health := pool.Health(); health.Healthy != 0 || health.Unknown != 1 {
		t.Fatalf("local path refusal fabricated upstream health: %+v", health)
	}
}

func TestCooldownExpiryDoesNotInventAHealthyEndpoint(t *testing.T) {
	t.Parallel()
	dead := newUpstream(t)
	upstreamURL := dead.srv.URL
	client := dead.srv.Client()
	dead.srv.Close()
	pool, err := enrollproxy.NewPool([]string{upstreamURL}, client, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	pool.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://relay.local/directory", nil))
	time.Sleep(10 * time.Millisecond)
	if health := pool.Health(); health.Healthy != 0 || health.Unhealthy != 1 || health.Unknown != 0 {
		t.Fatalf("health after cooldown but before a successful probe = %+v, want endpoint still unhealthy", health)
	}
}

// Every endpoint down is reported as unavailable, not as a success.
func TestEveryEndpointDownIsReportedRatherThanHidden(t *testing.T) {
	t.Parallel()
	dead := newUpstream(t)
	url := dead.srv.URL
	client := dead.srv.Client()
	dead.srv.Close()

	pool, err := enrollproxy.NewPool([]string{url}, client, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(pool)
	defer front.Close()

	resp, err := http.Get(front.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 when nothing is answering", resp.StatusCode)
	}
}

// A traversal path is cleaned BEFORE the allowlist sees it.
//
// "/acme/../api/v1/certificates" starts with a proxied prefix and resolves to
// one that is not. Relying on the outbound HTTP client to normalize it would
// make the confinement somebody else's property; cleaning first means the string
// the allowlist checks is the string that gets sent.
func TestATraversalPathIsCleanedBeforeTheAllowlistCheck(t *testing.T) {
	t.Parallel()
	up := newUpstream(t)
	p, err := enrollproxy.New(up.srv.URL, up.srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	for _, raw := range []string{
		"/acme/../api/v1/certificates",
		"/.well-known/est/../../api/v1/issuers",
		"/scep/../../metrics",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://relay.local", nil)
		// Set the path directly: a normalizing client would otherwise resolve
		// it before this handler ever saw it, which is the point.
		req.URL.Path = raw
		p.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Errorf("traversal path %q was proxied (status %d)", raw, rec.Code)
		}
	}
	if up.gotPath != "" {
		t.Errorf("a traversal path reached the control plane: %q", up.gotPath)
	}
}
