// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/auth"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/supportbundle"
)

// The passphrases and names these tests use are test values for a throwaway
// served install; they are not credentials of anything.
const (
	claimUser = "first.admin"
	claimPass = "correct horse battery staple"
	otherPass = "a different long passphrase"
)

// claimLab is a first-run lab with local sign-in on, small Argon2id costs, a
// controllable clock and a counter on the stand-in verification.
type claimLab struct {
	*firstRunLab
	dummies  atomic.Int32
	secrets  string
	idemNext atomic.Int32
}

// claimLabOptions varies the lab for one test. The zero value is the default lab:
// four hashing slots and the test client's loopback address trusted as a proxy,
// so a test chooses its source network with X-Forwarded-For.
type claimLabOptions struct {
	maxHashes      int
	untrustedProxy bool
	limits         *api.SpecialRouteAbuseLimits
	local          func(*api.LocalSignInConfig)
	settings       func(*FirstRunSettings)
	deps           func(*Deps)
}

func newClaimLab(t *testing.T) *claimLab { return newClaimLabWith(t, claimLabOptions{}) }

func newClaimLabWith(t *testing.T, o claimLabOptions) *claimLab {
	t.Helper()
	cl := &claimLab{}
	if o.maxHashes == 0 {
		o.maxHashes = 4
	}
	var lab *firstRunLab
	now := func() time.Time {
		if lab == nil {
			return time.Now().UTC()
		}
		return lab.clock()
	}
	cl.secrets = filepath.Join(t.TempDir(), "session.secret")
	lab = newFirstRunLab(t, func(s *FirstRunSettings) {
		s.Now = now
		if o.settings != nil {
			o.settings(s)
		}
	}, func(d *Deps) {
		d.AuthLocal = config.AuthLocal{Enabled: true, MaxConcurrentHashes: o.maxHashes}
		d.AuthSessionSecretFile = cl.secrets
		if !o.untrustedProxy {
			proxies, err := netsec.ParseTrustedProxies([]string{"127.0.0.1/32"})
			if err != nil {
				t.Fatal(err)
			}
			d.TrustedProxies = proxies
		}
		if o.deps != nil {
			o.deps(d)
		}
		if o.limits != nil {
			d.APIOptions = append(d.APIOptions, api.WithSpecialRouteAbuseLimits(*o.limits))
		}
		local := api.LocalSignInConfig{
			MaxConcurrentHashes: o.maxHashes,
			HashParams:          crypto.Argon2idParams{MemoryKiB: 64, Iterations: 1, Parallelism: 1},
			LinkFile:            d.FirstRun.Setup.LinkFile,
			DeviceKey:           api.DeriveLocalDeviceKey([]byte("claim lab session secret: 32 bytes!!")),
			Now:                 now,
			OnDummyVerify:       func() { cl.dummies.Add(1) },
			Seal: func(ctx context.Context, tenantID string, plaintext, aad []byte) ([]byte, error) {
				return sealTenantValue(ctx, lab.h.srv.tenantCrypto, lab.h.srv.kek, tenantID, plaintext, aad)
			},
			Open: func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
				return openTenantValue(ctx, lab.h.srv.tenantCrypto, lab.h.srv.kek, tenantID, sealed, aad)
			},
		}
		if o.local != nil {
			o.local(&local)
		}
		d.APIOptions = append(d.APIOptions, api.WithLocalSignIn(local))
	})
	cl.firstRunLab = lab
	if err := lab.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	return cl
}

// stageLegacyCredential reproduces a stored row written by the older release,
// which committed this projection before it revoked any browser sessions.
func (c *claimLab) stageLegacyCredential(t *testing.T, tenant, subject, pass, digest string, at time.Time) {
	t.Helper()
	sealed := c.sealedHash(t, tenant, subject, pass)
	if err := c.h.store.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		return c.h.store.ApplyLocalCredentialSetTx(t.Context(), tx, tenant, subject, store.LocalCredential{SourceSchema: projections.LocalCredentialSetEventBoundSchemaVersion, SourceEventID: sealed.EventID, SealedHash: sealed.SealedHash, SetAt: at, ChangeDigest: digest})
	}); err != nil {
		t.Fatal(err)
	}
}

func (c *claimLab) credentialRevision(t *testing.T, tenant, subject string) string {
	t.Helper()
	cred, found, err := c.h.store.LocalCredentialFor(t.Context(), tenant, subject)
	if err != nil || !found {
		t.Fatalf("read credential revision: found=%v err=%v", found, err)
	}
	return cred.Revision()
}

func (c *claimLab) advance(d time.Duration) {
	c.nowLock.Lock()
	c.now = c.now.Add(d)
	c.nowLock.Unlock()
}

type postOpts struct {
	headers map[string]string // overrides; an empty value removes the header
	jar     http.CookieJar
	raw     string // sent instead of the JSON encoding of body
}

func (c *claimLab) post(t *testing.T, path string, body any, o postOpts) (int, []byte, http.Header) {
	t.Helper()
	raw := o.raw
	if raw == "" {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, c.h.ts.URL+path, strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", c.h.ts.URL)
	req.Header.Set("Idempotency-Key", fmt.Sprintf("idem-%s-%d", t.Name(), c.idemNext.Add(1)))
	for k, v := range o.headers {
		if k == "Host" {
			req.Host = v // net/http sends req.Host, never a Host header value
		} else if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	cli := &http.Client{Jar: o.jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out, resp.Header
}

func (c *claimLab) claim(t *testing.T, code []byte, user, pass string, o postOpts) (int, []byte, http.Header) {
	return c.post(t, "/setup/claim", map[string]string{"code": string(code), "username": user, "passphrase": pass}, o)
}

func (c *claimLab) login(t *testing.T, user, pass string, o postOpts) (int, []byte, http.Header) {
	return c.post(t, "/auth/local/login", map[string]string{"username": user, "passphrase": pass}, o)
}

func newJar() http.CookieJar { j, _ := cookiejar.New(nil); return j }

func (c *claimLab) me(t *testing.T, jar http.CookieJar) (int, map[string]any) {
	t.Helper()
	resp, err := (&http.Client{Jar: jar}).Get(c.h.ts.URL + "/auth/me")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func (c *claimLab) claimed(t *testing.T, tenant string) bool {
	t.Helper()
	st, found, err := c.h.store.InstallStateFor(t.Context(), tenant)
	if err != nil || !found {
		t.Fatalf("install state: %v %v", found, err)
	}
	return st.State == store.InstallClaimed
}

func (c *claimLab) eventTypes(t *testing.T) map[string]int {
	t.Helper()
	out := map[string]int{}
	if err := c.h.log.Replay(t.Context(), 0, func(e events.Event) error { out[e.Type]++; return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

// claimedLab is a lab whose install is already claimed by claimUser.
func claimedLab(t *testing.T) (*claimLab, string) {
	t.Helper()
	c := newClaimLab(t)
	code := c.readLinkSecret(t)
	if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	return c, c.soleTenant(t)
}

func TestServedLocalReauthenticationPreservesRequester(t *testing.T) {
	c, tenant := claimedLab(t)
	jar := newJar()
	headers := map[string]string{"X-Trstctl-Reauthenticate": "1"}
	opts := postOpts{jar: jar, headers: headers}
	if st, _, h := c.login(t, claimUser, claimPass, opts); st != http.StatusUnauthorized || h.Get("Set-Cookie") != "" {
		t.Fatalf("no prior session: %d or cookie changed", st)
	}
	if st, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("local login = %d", st)
	}
	_, before := c.me(t, jar)
	if before["local_reauthentication"] != true || before["signed_in_at"] == nil {
		t.Fatal("the local session did not advertise fresh sign-in")
	}
	c.advance(-10 * time.Minute)
	if st, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("earlier sign-in = %d", st)
	}
	_, stale := c.me(t, jar)
	c.advance(10 * time.Minute)
	if st, _, _ := c.login(t, claimUser, claimPass, opts); st != http.StatusForbidden {
		t.Fatalf("missing CSRF token = %d", st)
	}
	u, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, cookie := range jar.Cookies(u) {
		if cookie.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = cookie.Value
		}
	}
	if st, _, h := c.login(t, claimUser, otherPass, opts); st != http.StatusUnauthorized || h.Get("Set-Cookie") != "" {
		t.Fatalf("wrong passphrase = %d or cookie changed", st)
	}
	if _, me := c.me(t, jar); me["signed_in_at"] != stale["signed_in_at"] {
		t.Fatal("a failed check advanced the sign-in time")
	}
	if st, _, _ := c.login(t, claimUser, claimPass, opts); st != http.StatusOK {
		t.Fatalf("fresh sign-in = %d", st)
	}
	st, me := c.me(t, jar)
	if st != http.StatusOK || me["subject"] != claimUser || me["tenant_id"] != tenant || me["local_reauthentication"] != true {
		t.Fatal("the verified session does not describe the same local identity")
	}
	oldTime, err := time.Parse(time.RFC3339, fmt.Sprint(stale["signed_in_at"]))
	newTime, newErr := time.Parse(time.RFC3339, fmt.Sprint(me["signed_in_at"]))
	if err != nil || newErr != nil || !newTime.After(oldTime) {
		t.Fatal("fresh sign-in did not advance the verified time")
	}
}

func TestServedClaimThenSignInEndToEnd(t *testing.T) {
	c := newClaimLab(t)
	tenant := c.soleTenant(t)
	code := c.readLinkSecret(t)
	jar := newJar()
	status, body, hdr := c.claim(t, code, claimUser, claimPass, postOpts{jar: jar})
	if status != http.StatusOK || !strings.Contains(string(body), `"claimed"`) {
		t.Fatalf("claim = %d %s", status, body)
	}
	if !c.claimed(t, tenant) {
		t.Fatal("install not claimed")
	}
	// Cookie attributes: the session cookie is HttpOnly, SameSite and path-wide.
	var sawSession bool
	for _, ck := range (&http.Response{Header: hdr}).Cookies() {
		if ck.Name == "trstctl_session" {
			sawSession = true
			if !ck.HttpOnly || ck.SameSite == http.SameSiteNoneMode || ck.Path != "/" {
				t.Fatalf("session cookie attributes: %+v", ck)
			}
		}
	}
	if !sawSession {
		t.Fatalf("no session cookie in %v", hdr["Set-Cookie"])
	}
	if st, me := c.me(t, jar); st != http.StatusOK || me["subject"] != claimUser {
		t.Fatalf("/auth/me after claim = %d %v", st, me)
	}
	if !firstrun.IsMarkedClaimed(c.link) {
		t.Fatal("the link file was not marked claimed")
	}
	got := c.eventTypes(t)
	for _, want := range []string{projections.EventInstallClaimed, "tenant.member.upserted", "tenant.member.login_source_bound", projections.EventLocalCredentialSet} {
		if got[want] != 1 {
			t.Fatalf("event %s count = %d, want 1 (%v)", want, got[want], got)
		}
	}
	// The member is bound to the local source.
	if _, _, source, found, _, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, claimUser); err != nil || !found || source != "local" {
		t.Fatalf("member binding = %q found=%v err=%v", source, found, err)
	}

	// Sign in with the passphrase from a clean browser.
	jar2 := newJar()
	if status, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar2}); status != http.StatusOK {
		t.Fatalf("login = %d %s", status, body)
	}
	if st, me := c.me(t, jar2); st != http.StatusOK || me["subject"] != claimUser {
		t.Fatalf("/auth/me after login = %d %v", st, me)
	}
	if c.eventTypes(t)[projections.EventLocalSignInSucceeded] != 1 {
		t.Fatal("a sign-in left no audit event")
	}
	// /auth/methods now offers local sign-in and no longer the setup claim.
	resp, err := http.Get(c.h.ts.URL + "/auth/methods")
	if err != nil {
		t.Fatal(err)
	}
	mb, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(mb), `"local":true`) {
		t.Fatalf("/auth/methods = %s", mb)
	}
}

func TestServedClaimRefusalsAreOneIdenticalResponseAndNeverBurnTheSecret(t *testing.T) {
	c := newClaimLab(t)
	tenant := c.soleTenant(t)
	first := c.readLinkSecret(t)
	// Supersede the first secret with a restart.
	if err := c.runner().Run(t.Context()); err != nil {
		t.Fatal(err)
	}
	second := c.readLinkSecret(t)

	type result struct {
		status int
		body   string
	}
	refuse := func(label string, code []byte) result {
		t.Helper()
		st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{})
		if st != http.StatusUnauthorized {
			t.Fatalf("%s: status %d body %s, want 401", label, st, body)
		}
		return result{st, string(body)}
	}
	wrong := refuse("wrong", []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123"))
	superseded := refuse("superseded", first)
	if wrong != superseded {
		t.Fatalf("wrong and superseded differ: %+v vs %+v", wrong, superseded)
	}
	// A failure never invalidates the live secret: it still verifies.
	if _, ok, _ := c.h.store.VerifySetupSecret(t.Context(), tenant, second, c.clock()); !ok {
		t.Fatal("failed claims burned the live secret")
	}
	// Expired.
	c.advance(61 * time.Minute)
	expired := refuse("expired", second)
	if expired != wrong {
		t.Fatalf("expired differs: %+v vs %+v", expired, wrong)
	}
	c.advance(-61 * time.Minute)
	// The live secret still works, once, after all those failures.
	jar := newJar()
	if st, body, _ := c.claim(t, second, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatalf("claim after failures = %d %s", st, body)
	}
	// Consumed: the same code, a different key and user, after the claim.
	consumed := refuse("consumed", second)
	if consumed != wrong {
		t.Fatalf("consumed differs: %+v vs %+v", consumed, wrong)
	}
	for _, r := range []result{wrong, superseded, expired, consumed} {
		if strings.Contains(r.body, string(first)) || strings.Contains(r.body, string(second)) {
			t.Fatalf("a refusal echoes the code: %s", r.body)
		}
	}
}

func TestServedClaimIdempotencyKeyReplayHasNoSecondEffect(t *testing.T) {
	c := newClaimLab(t)
	code := c.readLinkSecret(t)
	opts := postOpts{headers: map[string]string{"Idempotency-Key": "claim-replay-key-1"}}
	if st, body, _ := c.claim(t, code, claimUser, claimPass, opts); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	before := c.eventTypes(t)
	jar := newJar()
	opts.jar = jar
	st, body, _ := c.claim(t, code, claimUser, claimPass, opts)
	if st != http.StatusOK || !strings.Contains(string(body), "already_set_up") {
		t.Fatalf("replay = %d %s", st, body)
	}
	if code, _ := c.me(t, jar); code == http.StatusOK {
		t.Fatal("a replay minted a session")
	}
	after := c.eventTypes(t)
	for k, n := range after {
		if n != before[k] && !strings.HasPrefix(k, "auth.local.signin") {
			t.Fatalf("replay changed event %s: %d -> %d", k, before[k], n)
		}
	}
	// The replay is recognized by key, user name and code; the passphrase is
	// deliberately not part of the digest (so the record is no oracle for it),
	// so a retry with another passphrase changes nothing either.
	if st, body, _ := c.claim(t, code, claimUser, otherPass, opts); st != http.StatusOK || !strings.Contains(string(body), "already_set_up") {
		t.Fatalf("same key, other passphrase = %d %s", st, body)
	}
	if st, body, _ := c.login(t, claimUser, otherPass, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("the replay's passphrase became valid: %d %s", st, body)
	}
	// A different key is not a replay.
	if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("new key on a claimed install = %d, want 401", st)
	}
}

func TestServedClaimTwoServerInstancesOneWinner(t *testing.T) {
	c := newClaimLab(t)
	tenant := c.soleTenant(t)
	code := c.readLinkSecret(t)
	// A second server over the same database and event log, as a second node.
	second, err := Build(t.Context(), c.deps)
	if err != nil {
		t.Fatalf("second Build: %v", err)
	}
	cleanupServedServer(t, second)
	ts2 := httptest.NewServer(second.Handler())
	t.Cleanup(ts2.Close)
	targets := []string{c.h.ts.URL, ts2.URL}

	const n = 8
	var wg sync.WaitGroup
	statuses := make([]int, n)
	bodies := make([]string, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			base := targets[i%2]
			b, _ := json.Marshal(map[string]string{"code": string(code), "username": fmt.Sprintf("racer%d", i), "passphrase": claimPass + fmt.Sprint(i)})
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/setup/claim", bytes.NewReader(b))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", base)
			req.Header.Set("Idempotency-Key", fmt.Sprintf("race-%d", i))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				statuses[i] = -1
				bodies[i] = err.Error()
				return
			}
			rb, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			statuses[i], bodies[i] = resp.StatusCode, string(rb)
		}()
	}
	close(start)
	wg.Wait()
	wins := 0
	for i, st := range statuses {
		switch st {
		case http.StatusOK:
			wins++
		case http.StatusUnauthorized, http.StatusTooManyRequests:
		default:
			t.Fatalf("racer %d: %d %s", i, st, bodies[i])
		}
	}
	if wins != 1 {
		t.Fatalf("%d claims won (%v), want exactly 1", wins, statuses)
	}
	got := c.eventTypes(t)
	for _, k := range []string{projections.EventInstallClaimed, projections.EventLocalCredentialSet} {
		if got[k] != 1 {
			t.Fatalf("%s events = %d, want 1", k, got[k])
		}
	}
	if !c.claimed(t, tenant) {
		t.Fatal("not claimed")
	}
	creds := 0
	for i := 0; i < n; i++ {
		if _, ok, _ := c.h.store.LocalCredentialFor(t.Context(), tenant, fmt.Sprintf("racer%d", i)); ok {
			creds++
		}
	}
	if creds != 1 {
		t.Fatalf("%d credentials exist, want 1", creds)
	}
}

func TestServedClaimThrottlesPerSourceAndAnswersRetryAfter(t *testing.T) {
	c := newClaimLab(t)
	bad := []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123")
	var last int
	var hdr http.Header
	for i := 0; i < 12; i++ {
		last, _, hdr = c.claim(t, bad, claimUser, claimPass, postOpts{})
		if last == http.StatusTooManyRequests {
			break
		}
		if last != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d", i, last)
		}
	}
	if last != http.StatusTooManyRequests || hdr.Get("Retry-After") == "" {
		t.Fatalf("no 429 with Retry-After after repeated failures: %d %v", last, hdr)
	}
	// A wrong code from the throttled network keeps getting 429, and nothing is burned.
	if st, _, _ := c.claim(t, bad, claimUser, claimPass, postOpts{}); st != http.StatusTooManyRequests {
		t.Fatalf("throttled wrong code = %d, want 429", st)
	}
	// The right code is never refused by a throttle: failures are what is counted.
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("throttled right code = %d %s, want the claim to succeed", st, body)
	}
	// Failures are counted, not logged one by one into the event log.
	for k, n := range c.eventTypes(t) {
		if strings.Contains(k, "failure") && n > 1 {
			t.Fatalf("%d %s events for 10 failures", n, k)
		}
	}
}

func TestServedLoginIsGenericDummyVerifiesAndBacksOffWithoutLock(t *testing.T) {
	// The known user's attempts come from the administrator's own browser, which
	// holds a device cookie: its wait is its own and the cookieless budget (10 an
	// hour across all networks, tested separately) does not apply to it. The
	// schedule below is the same function either way.
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{})
	dev := postOpts{jar: jar}
	generic := func(st int, body []byte) string {
		t.Helper()
		if st != http.StatusUnauthorized {
			t.Fatalf("status %d body %s, want 401", st, body)
		}
		return string(body)
	}
	before := c.dummies.Load()
	st, b, _ := c.login(t, "nobody.here", claimPass, postOpts{})
	unknown := generic(st, b)
	if c.dummies.Load() != before+1 {
		t.Fatalf("an unknown user did not take the stand-in verification (%d -> %d)", before, c.dummies.Load())
	}
	before = c.dummies.Load()
	st, b, _ = c.login(t, claimUser, otherPass, dev)
	wrong := generic(st, b)
	if c.dummies.Load() != before {
		t.Fatal("a known user's wrong passphrase took the stand-in instead of the real verify")
	}
	if unknown != wrong {
		t.Fatalf("unknown and wrong-passphrase responses differ:\n%s\n%s", unknown, b)
	}
	// Backoff 1, 2, 4, 8, 15 minutes: the right passphrase is refused during it
	// (with the same body, through the stand-in) and accepted once it ends.
	// One failure was already counted above. The first store.LocalFreeFailures
	// cost no wait (a typo must not make the owner wait), so count up to the
	// last free one; the next failure starts the first backoff.
	for k := 1; k < store.LocalFreeFailures; k++ {
		st, b, _ = c.login(t, claimUser, otherPass, dev)
		generic(st, b)
	}
	st, b, _ = c.login(t, claimUser, otherPass, dev)
	generic(st, b)
	wantBackoff := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, d := range wantBackoff {
		if i > 0 {
			c.advance(wantBackoff[i-1] + time.Second) // #nosec G602 -- i-1 is in range inside the i > 0 guard
			st, b, _ = c.login(t, claimUser, otherPass, dev)
			generic(st, b)
		}
		pre := c.dummies.Load()
		st, b, _ := c.login(t, claimUser, claimPass, dev)
		if got := generic(st, b); got != wrong {
			t.Fatalf("backoff response differs: %s", got)
		}
		if c.dummies.Load() != pre+1 {
			t.Fatalf("round %d: a backed-off account was verified for real", i)
		}
		// Just before the end of the window it is still refused.
		c.advance(d - time.Second)
		if st, _, _ := c.login(t, claimUser, claimPass, dev); st != http.StatusUnauthorized {
			t.Fatalf("round %d: right passphrase accepted before backoff %s ended", i, d)
		}
		c.advance(-(d - time.Second))
	}
	// No hard lock: once the window ends the right passphrase signs in.
	c.advance(15*time.Minute + time.Second)
	if st, body, _ := c.login(t, claimUser, claimPass, dev); st != http.StatusOK {
		t.Fatalf("sign-in after backoff = %d %s", st, body)
	}
	// And the counter resets: a wrong passphrase now backs off for one minute only.
	st, b, _ = c.login(t, claimUser, otherPass, dev)
	generic(st, b)
	c.advance(61 * time.Second)
	if st, body, _ := c.login(t, claimUser, claimPass, dev); st != http.StatusOK {
		t.Fatalf("counter did not reset after a success: %d %s", st, body)
	}
}

func TestServedPreSessionCSRFAndContentType(t *testing.T) {
	c := newClaimLab(t)
	code := c.readLinkSecret(t)
	tenant := c.soleTenant(t)
	cases := map[string]postOpts{
		"cross-origin":     {headers: map[string]string{"Origin": "https://evil.example"}},
		"null origin":      {headers: map[string]string{"Origin": "null"}},
		"no origin":        {headers: map[string]string{"Origin": ""}},
		"cross-site fetch": {headers: map[string]string{"Sec-Fetch-Site": "cross-site"}},
		"form post":        {headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}},
		"text/plain":       {headers: map[string]string{"Content-Type": "text/plain"}},
		"no content type":  {headers: map[string]string{"Content-Type": ""}},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			st, body, _ := c.claim(t, code, claimUser, claimPass, o)
			if st != http.StatusForbidden && st != http.StatusUnsupportedMediaType {
				t.Fatalf("claim = %d %s", st, body)
			}
			st, body, _ = c.login(t, claimUser, claimPass, o)
			if st != http.StatusForbidden && st != http.StatusUnsupportedMediaType {
				t.Fatalf("login = %d %s", st, body)
			}
		})
	}
	if c.claimed(t, tenant) {
		t.Fatal("a forged request claimed the install")
	}
	// The same-origin header the browser sends is accepted.
	if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{headers: map[string]string{"Sec-Fetch-Site": "same-origin"}}); st != http.StatusOK {
		t.Fatalf("same-origin claim = %d %s", st, body)
	}
}

func TestServedPassphraseChangeNeedsStepUpRevokesOtherSessionsAndBindsSource(t *testing.T) {
	c, tenant := claimedLab(t)
	// Two sessions for the same admin.
	a, b := newJar(), newJar()
	for _, j := range []http.CookieJar{a, b} {
		if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: j}); st != http.StatusOK {
			t.Fatalf("login = %d %s", st, body)
		}
	}
	csrf := func(j http.CookieJar) string {
		u, _ := url.Parse(c.h.ts.URL)
		for _, ck := range j.Cookies(u) {
			if ck.Name == "trstctl_csrf" {
				return ck.Value
			}
		}
		t.Fatal("no csrf cookie")
		return ""
	}
	change := func(j http.CookieJar, cur, next, key string) (int, []byte) {
		st, body, _ := c.post(t, "/api/v1/auth/local/passphrase", map[string]string{"current_passphrase": cur, "new_passphrase": next},
			postOpts{jar: j, headers: map[string]string{"X-CSRF-Token": csrf(j), "Idempotency-Key": key}})
		return st, body
	}
	// Unauthenticated: refused.
	if st, _, _ := c.post(t, "/api/v1/auth/local/passphrase", map[string]string{"current_passphrase": claimPass, "new_passphrase": otherPass}, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("anonymous change = %d, want 401", st)
	}
	// A wrong current passphrase is refused and counts as a failure.
	if st, body := change(a, otherPass, "yet another long one", "chg-1"); st != http.StatusForbidden {
		t.Fatalf("wrong current = %d %s", st, body)
	}
	// A session whose AuthTime is older than the 15-minute window needs a fresh
	// sign-in first. (The issuer clamps AuthTime to its own clock, so the stale
	// session is minted directly.)
	secret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", c.secrets)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newBrowserSessionIssuer(secret, time.Hour, c.h.store)
	staleTok, err := issuer.IssueSignIn(t.Context(), auth.SignIn{Subject: claimUser, TenantID: tenant, Roles: []string{"admin"},
		AuthTime: time.Now().Add(-20 * time.Minute), Source: "local", LocalCredentialRevision: c.credentialRevision(t, tenant, claimUser)})
	if err != nil {
		t.Fatal(err)
	}
	stale := newJar()
	su, _ := url.Parse(c.h.ts.URL)
	stale.SetCookies(su, []*http.Cookie{
		{Name: "trstctl_session", Value: staleTok, Path: "/"},  // #nosec G124 -- test client cookie for the test's own plain-HTTP loopback server (CWE-614)
		{Name: "trstctl_csrf", Value: "stale-csrf", Path: "/"}, // #nosec G124 -- test client cookie, same server (CWE-614)
	})
	if st, body := change(stale, claimPass, otherPass, "chg-2"); st != http.StatusUnauthorized || !strings.Contains(string(body), "insufficient_user_authentication") {
		t.Fatalf("stale session change = %d %s, want 401 step-up", st, body)
	}
	// Sign in again (the wrong-current backoff has ended), then change.
	c.advance(2 * time.Minute)
	fresh := newJar()
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: fresh}); st != http.StatusOK {
		t.Fatalf("fresh login = %d %s", st, body)
	}
	if st, body := change(fresh, claimPass, claimPass, "chg-3"); st != http.StatusUnprocessableEntity {
		t.Fatalf("same passphrase = %d %s, want 422", st, body)
	}
	if st, body := change(fresh, claimPass, "short", "chg-4"); st != http.StatusUnprocessableEntity {
		t.Fatalf("short passphrase = %d %s, want 422", st, body)
	}
	if st, body := change(fresh, claimPass, otherPass, "chg-5"); st != http.StatusOK {
		t.Fatalf("change = %d %s", st, body)
	}
	// The other sessions are revoked; the one that changed it is renewed.
	for name, j := range map[string]http.CookieJar{"a": a, "b": b} {
		if st, _ := c.me(t, j); st != http.StatusUnauthorized {
			t.Fatalf("session %s survived the change: /auth/me = %d", name, st)
		}
	}
	if st, _ := c.me(t, fresh); st != http.StatusOK {
		t.Fatalf("the changing session was revoked too: %d", st)
	}
	// The old passphrase no longer works; the new one does.
	c.advance(20 * time.Minute)
	if st, _, _ := c.login(t, claimUser, claimPass, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("old passphrase = %d", st)
	}
	c.advance(20 * time.Minute)
	if st, body, _ := c.login(t, claimUser, otherPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("new passphrase = %d %s", st, body)
	}
	// A retry of the same change (same key and body) has no second effect.
	n := c.eventTypes(t)[projections.EventLocalCredentialSet]
	if n != 2 {
		t.Fatalf("credential.set events = %d, want 2 (claim + change)", n)
	}
	_ = tenant
}

func TestServedLoginSourceBindingHoldsBothWays(t *testing.T) {
	c, tenant := claimedLab(t)
	ctx := t.Context()
	// A session of another source for the local administrator's subject gets
	// nothing: the member record is bound to "local".
	secret, err := loadOrCreateNamedSessionSecret("auth.session_secret_file", c.secrets)
	if err != nil {
		t.Fatal(err)
	}
	issuer := newBrowserSessionIssuer(secret, time.Hour, c.h.store)
	tok, err := issuer.IssueSignIn(ctx, auth.SignIn{Subject: claimUser, TenantID: tenant, Roles: []string{"viewer"}, Source: "oidc"})
	if err != nil {
		t.Fatal(err)
	}
	imp := newJar()
	u, _ := url.Parse(c.h.ts.URL)
	imp.SetCookies(u, []*http.Cookie{{Name: "trstctl_session", Value: tok, Path: "/"}}) // #nosec G124 -- test client cookie for the test's own plain-HTTP loopback server (CWE-614)
	if st, me := c.me(t, imp); st == http.StatusOK {
		if roles, _ := me["roles"].([]any); len(roles) != 0 {
			t.Fatalf("an OIDC-sourced session holds %v under the local administrator's record", roles)
		}
	}

	// The other way: a member bound to an identity provider cannot sign in
	// locally even if a credential were somehow set for it.
	adminScopes := []string{"access:write", "access:role.assign"}
	for _, p := range authz.BuiltinRoles()["auditor"].Permissions {
		adminScopes = append(adminScopes, string(p))
	}
	adminTok := seedServedAPIToken(t, ctx, c.h.store, tenant, "people-admin", adminScopes)
	upsertMember(t, c.h.ts, adminTok, "idp-user", []string{"auditor"})
	if err := c.h.srv.orch.BindMemberLoginSource(ctx, tenant, "idp-user", "oidc", ""); err != nil {
		t.Fatal(err)
	}
	c.stageLegacyCredential(t, tenant, "idp-user", claimPass, strings.Repeat("a", 64), c.clock())
	if st, body, _ := c.login(t, "idp-user", claimPass, postOpts{}); st != http.StatusUnauthorized {
		t.Fatalf("an IdP-bound member signed in locally: %d %s", st, body)
	}
}

// sealedHash hashes pass with the lab's fast parameters and seals it for
// (tenant, subject) exactly as the API does.
func (c *claimLab) sealedHash(t *testing.T, tenant, subject, pass string) orchestrator.PreparedLocalCredential {
	t.Helper()
	h, err := crypto.HashArgon2id([]byte(pass), crypto.Argon2idParams{MemoryKiB: 64, Iterations: 1, Parallelism: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Wipe(h)
	id := events.NewID()
	aad, err := projections.LocalCredentialSealAAD(tenant, subject, projections.LocalCredentialSetEventBoundSchemaVersion, id)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealTenantValue(t.Context(), c.h.srv.tenantCrypto, c.h.srv.kek, tenant, h, aad)
	if err != nil {
		t.Fatal(err)
	}
	return orchestrator.PreparedLocalCredential{EventID: id, SealedHash: sealed}
}

func TestServedRebuildFromEventsRecreatesCredentialAndClaimedState(t *testing.T) {
	c, tenant := claimedLab(t)
	ref := claimUser
	before, ok, err := c.h.store.LocalCredentialFor(t.Context(), tenant, ref)
	if err != nil || !ok {
		t.Fatalf("credential before: %v %v", ok, err)
	}
	if err := projections.New(c.h.store).Rebuild(t.Context(), c.h.log); err != nil {
		t.Fatal(err)
	}
	after, ok, err := c.h.store.LocalCredentialFor(t.Context(), tenant, ref)
	if err != nil || !ok || !bytes.Equal(after.SealedHash, before.SealedHash) {
		t.Fatalf("credential after rebuild: %+v %v %v", after, ok, err)
	}
	if !c.claimed(t, tenant) {
		t.Fatal("rebuild lost the claimed state")
	}
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("login after rebuild = %d %s", st, body)
	}
}

func TestServedRLSHidesLocalCredentialsFromOtherTenants(t *testing.T) {
	c, tenant := claimedLab(t)
	other := "c0590000-0000-4000-8000-000000000001"
	registerServerTestTenant(t, c.h.store, c.h.log, other, "other tenant")
	var n int
	err := c.h.store.WithTenant(t.Context(), other, func(tx pgx.Tx) error {
		return tx.QueryRow(t.Context(), `SELECT count(*) FROM local_credentials`).Scan(&n)
	})
	if err != nil || n != 0 {
		t.Fatalf("another tenant sees %d credentials (%v)", n, err)
	}
	if _, ok, _ := c.h.store.LocalCredentialFor(t.Context(), other, claimUser); ok {
		t.Fatal("a cross-tenant read returned a credential")
	}
	if _, ok, _ := c.h.store.LocalCredentialFor(t.Context(), tenant, claimUser); !ok {
		t.Fatal("the owner cannot read its own credential")
	}
}

func TestServedPassphraseAndCodeNeverReachLogsEventsErrorsOrBundle(t *testing.T) {
	c := newClaimLab(t)
	code := c.readLinkSecret(t)
	plain := strings.ReplaceAll(string(code), "-", "")
	var bodies [][]byte
	_, b, _ := c.claim(t, []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123"), claimUser, claimPass, postOpts{})
	bodies = append(bodies, b)
	_, b, _ = c.claim(t, code, claimUser, "short", postOpts{})
	bodies = append(bodies, b)
	_, b, _ = c.claim(t, code, claimUser, claimPass, postOpts{})
	bodies = append(bodies, b)
	_, b, _ = c.login(t, claimUser, otherPass, postOpts{})
	bodies = append(bodies, b)
	_, b, _ = c.login(t, claimUser, claimPass, postOpts{})
	bodies = append(bodies, b)
	_, b, _ = c.post(t, "/setup/claim", nil, postOpts{raw: `{"code": 1, "unknown": "` + claimPass + `"`})
	bodies = append(bodies, b)
	needles := []string{claimPass, otherPass, string(code), plain}
	for _, body := range bodies {
		for _, n := range needles {
			if bytes.Contains(body, []byte(n)) {
				t.Fatalf("a response body carries a secret: %s", body)
			}
		}
	}
	logs := c.logs.String()
	for _, n := range needles {
		if strings.Contains(logs, n) {
			t.Fatalf("a log line carries %q", n[:4])
		}
	}
	// A support bundle made beside the service, with its log, carries none of them.
	logFile := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(logFile, []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := supportbundle.Create(t.Context(), supportbundle.Options{
		Getenv: func(string) string { return "" }, Output: filepath.Join(t.TempDir(), "bundle.tar.gz"), LogFile: logFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertArchiveLacks(t, bundle, needles...)
	err = c.h.log.Replay(t.Context(), 0, func(e events.Event) error {
		raw, _ := json.Marshal(e)
		for _, n := range needles {
			if bytes.Contains(raw, []byte(n)) {
				t.Errorf("event %s carries a secret", e.Type)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestServedClaimedAdministratorKeepsLocalSignInAfterOIDCSetup(t *testing.T) {
	c, tenant := claimedLab(t)
	const clientID = "setup-test-console"
	idp := newMockIdP(t, clientID)
	idp.registerUser("first-person", claimUser, map[string]any{"tenant": tenant})
	idp.registerUser("ordinary-person", "sso-operator", map[string]any{"tenant": tenant})

	ts := httptest.NewUnstartedServer(nil)
	t.Cleanup(ts.Close)
	baseURL := "http://" + ts.Listener.Addr().String()
	d := c.deps
	d.FirstRun = nil // a claimed installation now starts with an identity provider
	d.APIOptions = nil
	d.OIDC = config.OIDC{
		Enabled: true, Issuer: idp.issuer, ClientID: clientID,
		AuthEndpoint: idp.issuer + "/authorize", TokenEndpoint: idp.issuer + "/token",
		RedirectURI: baseURL + "/auth/callback", JWKSJSON: idp.jwksJSON(t),
		SessionSecretFile: c.secrets, SessionTTL: "1h",
		TenantClaim: "tenant", ClaimIsTenant: true, DefaultRoles: []string{"viewer"},
	}
	d.AuthHTTPClient = &http.Client{Timeout: 5 * time.Second}
	restarted, err := Build(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	cleanupServedServer(t, restarted)
	ts.Config.Handler = restarted.Handler()
	ts.Start()

	ordinary := newJar()
	servedOIDCLoginF263(t, ts.URL, idp, ordinary, "ordinary-person")
	roles, _ := servedSessionMeF263(t, ts.URL, ordinary)
	if len(roles) != 1 || roles[0] != "viewer" {
		t.Fatalf("ordinary OIDC session roles = %v, want viewer", roles)
	}

	jar := newJar()
	resp := servedOIDCCallback(t, ts.URL, idp, jar, "first-person")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("OIDC callback for the local administrator = %d, want 403", resp.StatusCode)
	}
	for _, cookie := range resp.Cookies() {
		if (cookie.Name == "trstctl_session" || cookie.Name == "__Host-trstctl_session") && cookie.Value != "" {
			t.Fatal("the refused callback issued a session cookie")
		}
	}
	_, status, source, found, _, err := c.h.store.MemberSessionAuthorityWithSource(t.Context(), tenant, claimUser)
	if err != nil || !found || status != "active" || source != "local" {
		t.Fatalf("claimed member after OIDC sign-in: found=%t status=%q source=%q err=%v", found, status, source, err)
	}
}
