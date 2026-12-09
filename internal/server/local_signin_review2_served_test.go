// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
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
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/privacy"
)

// Regression tests for the second security review of the built-in administrator
// sign-in (first-run-slice3-security-review-2.md). Each fails on the code it
// reviewed.

const wrongResetCode = "ABCDE-FGHJK-MNPQR-STVWX-YZ0123"

// freshNetworkGuesses sends n wrong passphrases for the administrator, each from
// a network that has never been seen (IPv4 /32s and IPv6 /64s of one /48), and
// returns how many verified the real credential.
func (c *claimLab) freshNetworkGuesses(t *testing.T, n int) (real int) {
	t.Helper()
	pre := c.dummies.Load()
	for i := 0; i < n; i++ {
		ip := fmt.Sprintf("10.%d.%d.1", i/250, i%250)
		if i%2 == 1 {
			ip = fmt.Sprintf("2001:db8:77:%x::1", i)
		}
		if st, _, _ := c.login(t, claimUser, otherPass, from(ip)); st != http.StatusUnauthorized {
			t.Fatalf("guess %d from %s = %d, want the generic 401", i, ip, st)
		}
	}
	return n - int(c.dummies.Load()-pre)
}

// deviceCookieValue returns the device cookie the jar holds for the lab.
func (c *claimLab) deviceCookie(t *testing.T, jar http.CookieJar) *http.Cookie {
	t.Helper()
	u, _ := url.Parse(c.h.ts.URL)
	for _, ck := range jar.Cookies(u) {
		if strings.HasSuffix(ck.Name, "trstctl_device") {
			return ck
		}
	}
	return nil
}

// claimWithJar claims the install through a jar, so the browser holds a device cookie.
func claimedLabWithDevice(t *testing.T, o claimLabOptions) (*claimLab, string, http.CookieJar) {
	t.Helper()
	c := newClaimLabWith(t, o)
	jar := newJar()
	st, body, hdr := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{jar: jar})
	if st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	var set *http.Cookie
	for _, ck := range (&http.Response{Header: hdr}).Cookies() {
		if strings.HasSuffix(ck.Name, "trstctl_device") {
			set = ck
		}
	}
	if set == nil {
		t.Fatalf("the claim set no device cookie: %v", hdr["Set-Cookie"])
	}
	if !set.HttpOnly || set.SameSite != http.SameSiteStrictMode || set.Path != "/" || set.Domain != "" || set.Secure || set.Name != "trstctl_device" {
		t.Fatalf("device cookie attributes over plain HTTP: %+v", set)
	}
	if time.Until(set.Expires) < 24*time.Hour {
		t.Fatalf("the device cookie is not long-lived: %v", set.Expires)
	}
	for _, secretish := range []string{claimPass, "argon2", claimUser} {
		if strings.Contains(set.Value, secretish) {
			t.Fatalf("the device cookie carries %q", secretish)
		}
	}
	return c, c.soleTenant(t), jar
}

// N1: guessing from many networks is bounded by one per-account budget, not by
// the number of networks the attacker holds.
func TestServedFreshNetworksShareOneBoundedCookielessBudget(t *testing.T) {
	c, _ := claimedLab(t)
	if real := c.freshNetworkGuesses(t, 300); real != api.LocalCookielessLimit {
		t.Fatalf("300 fresh networks got %d real verifications of the administrator's hash, want exactly the budget of %d", real, api.LocalCookielessLimit)
	}
	// Past the budget a cookieless sign-in is the generic 401 through the stand-in,
	// the right passphrase included, and the body is the same as any failure.
	pre := c.dummies.Load()
	st, body, _ := c.login(t, claimUser, claimPass, from("198.51.100.77"))
	_, wrong, _ := c.login(t, claimUser, otherPass, from("198.51.100.78"))
	if st != http.StatusUnauthorized || string(body) != string(wrong) || c.dummies.Load() != pre+2 {
		t.Fatalf("the right passphrase without a device cookie, budget spent = %d %s (stand-in verifies %d, want 2)", st, body, c.dummies.Load()-pre)
	}
	// It is a delay, never a lock: the window ends by itself.
	c.advance(api.LocalCookielessWindow + time.Second)
	if st, body, _ := c.login(t, claimUser, claimPass, from("198.51.100.77")); st != http.StatusOK {
		t.Fatalf("after the window = %d %s", st, body)
	}
}

// N1 and N4: a browser that has signed in is never refused because of other
// clients' failures, whatever the attacker does; it keeps its own backoff.
func TestServedDeviceCookieHolderSignsInWhileTheCookielessBudgetIsSpent(t *testing.T) {
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{})
	const office = "198.51.100.9"
	// The administrator mistypes once from the office (the N4 setup).
	if st, _, _ := c.login(t, claimUser, otherPass, postOpts{jar: jar, headers: from(office).headers}); st != http.StatusUnauthorized {
		t.Fatalf("mistyped passphrase = %d", st)
	}
	// The attacker sustains failures from 300 fresh networks and from the office's own network.
	if real := c.freshNetworkGuesses(t, 300); real != api.LocalCookielessLimit {
		t.Fatalf("real verifications from 300 fresh networks = %d, want %d", real, api.LocalCookielessLimit)
	}
	var throttled bool
	for i := 0; i < 40; i++ {
		if st, _, _ := c.login(t, claimUser, otherPass, from(office)); st == http.StatusTooManyRequests {
			throttled = true
		}
	}
	if !throttled {
		t.Fatal("the cookieless failures from the office network were never throttled (test premise)")
	}
	// A cookieless sign-in from the office is refused now, the right passphrase included.
	if st, _, _ := c.login(t, claimUser, claimPass, from(office)); st == http.StatusOK {
		t.Fatal("a cookieless sign-in succeeded while its network and the budget were spent")
	}
	// The administrator's browser signs in, from the office and from a clean network,
	// and it is a real verification (not the stand-in).
	pre := c.dummies.Load()
	for _, ip := range []string{office, "192.0.2.77"} {
		if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar, headers: from(ip).headers}); st != http.StatusOK {
			t.Fatalf("the device holder from %s = %d %s", ip, st, body)
		}
	}
	if c.dummies.Load() != pre {
		t.Fatal("the device holder's sign-in was answered by the stand-in")
	}
}

// A device holder keeps its own two free failures and then its own backoff, and
// the backoff ends by itself.
func TestServedDeviceCookieHolderHasItsOwnBackoffNeverALock(t *testing.T) {
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{})
	opts := postOpts{jar: jar, headers: from("198.51.100.9").headers}
	for i := 0; i < 3; i++ {
		if st, _, _ := c.login(t, claimUser, otherPass, opts); st != http.StatusUnauthorized {
			t.Fatalf("wrong passphrase %d = %d", i, st)
		}
	}
	pre := c.dummies.Load()
	if st, _, _ := c.login(t, claimUser, claimPass, opts); st != http.StatusUnauthorized || c.dummies.Load() != pre+1 {
		t.Fatalf("a device in backoff verified the real credential (status %d)", st)
	}
	c.advance(2 * time.Minute)
	if st, body, _ := c.login(t, claimUser, claimPass, opts); st != http.StatusOK {
		t.Fatalf("after the device's backoff = %d %s", st, body)
	}
}

// A forged or tampered device cookie is no cookie: with the cookieless budget
// spent it gets the stand-in like any guesser.
func TestServedForgedDeviceCookieIsTreatedAsNone(t *testing.T) {
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{})
	good := c.deviceCookie(t, jar)
	if good == nil {
		t.Fatal("no device cookie in the jar")
	}
	if real := c.freshNetworkGuesses(t, 40); real != api.LocalCookielessLimit {
		t.Fatalf("budget not spent: %d", real)
	}
	cookieHeader := func(v string) map[string]string {
		return map[string]string{"Cookie": good.Name + "=" + v, "X-Forwarded-For": "198.51.100.200"}
	}
	last := good.Value[len(good.Value)-1]
	swap := byte('A')
	if last == 'A' {
		swap = 'B'
	}
	for name, v := range map[string]string{
		"tampered MAC": good.Value[:len(good.Value)-1] + string(swap),
		"garbage":      "v1.x.y.z",
		"empty":        "",
		"no such form": strings.ReplaceAll(good.Value, ".", "-"),
	} {
		pre := c.dummies.Load()
		if st, _, _ := c.login(t, claimUser, claimPass, postOpts{headers: cookieHeader(v)}); st != http.StatusUnauthorized || c.dummies.Load() != pre+1 {
			t.Errorf("%s: status %d, stand-in verifies %d; a bad cookie must not open the device path", name, st, c.dummies.Load()-pre)
		}
	}
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{headers: cookieHeader(good.Value)}); st != http.StatusOK {
		t.Fatalf("the genuine cookie = %d %s", st, body)
	}
}

// N2: floods past the in-memory ceiling never refuse a correct setup code, a
// valid device-cookie sign-in, or a correct reset code.
func TestServedFloodPastTheCeilingNeverBlocksTheRealClaim(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{limits: &api.SpecialRouteAbuseLimits{AuthGlobal: 30}})
	bad := []byte(wrongResetCode)
	var over int
	for i := 0; i < 90; i++ {
		st, _, hdr := c.claim(t, bad, claimUser, claimPass, from(fmt.Sprintf("198.18.%d.%d", i/200, i%200+1)))
		switch st {
		case http.StatusUnauthorized:
		case http.StatusTooManyRequests:
			over++
			if hdr.Get("Retry-After") == "" {
				t.Fatal("a refused flood request carries no Retry-After")
			}
		default:
			t.Fatalf("flood request %d = %d", i, st)
		}
	}
	if over == 0 {
		t.Fatal("the flood never passed the ceiling (test premise): the ceiling must refuse wrong codes")
	}
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, from("203.0.113.250")); st != http.StatusOK {
		t.Fatalf("the real claim after the flood = %d %s", st, body)
	}
}

func TestServedFloodNeverBlocksTheRealClaimFromLoopbackOnly(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{
		limits: &api.SpecialRouteAbuseLimits{AuthGlobal: 30},
		local:  func(l *api.LocalSignInConfig) { l.ClaimLoopbackOnly = true },
	})
	for i := 0; i < 90; i++ {
		if st, _, _ := c.claim(t, []byte(wrongResetCode), claimUser, claimPass, from(fmt.Sprintf("198.18.0.%d", i+1))); st != http.StatusForbidden {
			t.Fatalf("a remote claim with claim_loopback_only = %d, want 403", st)
		}
	}
	// No forwarding header: the TCP peer itself is the loopback address.
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("the real claim from the host = %d %s", st, body)
	}
}

func TestServedFloodPastTheCeilingNeverBlocksADeviceCookieSignIn(t *testing.T) {
	c, _, jar := claimedLabWithDevice(t, claimLabOptions{limits: &api.SpecialRouteAbuseLimits{AuthGlobal: 30}})
	var over int
	for i := 0; i < 90; i++ {
		st, _, _ := c.post(t, "/auth/local/login", nil, postOpts{raw: "{", headers: map[string]string{"X-Forwarded-For": fmt.Sprintf("198.18.0.%d", i+1)}})
		if st == http.StatusTooManyRequests {
			over++
		}
	}
	if over == 0 {
		t.Fatal("the flood never passed the ceiling (test premise)")
	}
	if st, body, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar, headers: from("198.51.100.200").headers}); st != http.StatusOK {
		t.Fatalf("the device holder after the flood = %d %s", st, body)
	}
}

// issueResetLink issues a reset link the way the host command does.
func (c *claimLab) issueResetLink(t *testing.T, tenant, username string) []byte {
	t.Helper()
	canonical, err := firstrun.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := c.clock()
	id := fmt.Sprintf("30000000-0000-4000-8000-%012d", c.idemNext.Add(1))
	if err := c.h.srv.orch.IssueLocalReset(t.Context(), tenant, username, id, firstrun.Hash(canonical), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return canonical
}

func (c *claimLab) reset(t *testing.T, code []byte, user, pass, key, ip string) (int, []byte) {
	t.Helper()
	h := map[string]string{"X-Forwarded-For": ip}
	if key != "" {
		h["Idempotency-Key"] = key
	}
	st, b, _ := c.post(t, "/auth/local/reset", map[string]string{"code": string(code), "username": user, "passphrase": pass}, postOpts{headers: h})
	return st, b
}

func TestServedFloodPastTheCeilingNeverBlocksTheRealReset(t *testing.T) {
	c, tenant := claimedLabWith(t, claimLabOptions{limits: &api.SpecialRouteAbuseLimits{AuthGlobal: 30}})
	code := c.issueResetLink(t, tenant, claimUser)
	var over int
	for i := 0; i < 90; i++ {
		st, _ := c.reset(t, []byte(wrongResetCode), claimUser, otherPass, "", fmt.Sprintf("198.18.%d.%d", i/200, i%200+1))
		if st == http.StatusTooManyRequests {
			over++
		}
	}
	if over == 0 {
		t.Fatal("the flood never passed the ceiling (test premise)")
	}
	if st, b := c.reset(t, code, claimUser, otherPass, "", "203.0.113.250"); st != http.StatusOK {
		t.Fatalf("the real reset after the flood = %d %s", st, b)
	}
}

// claimedLabWith is claimedLab with options.
func claimedLabWith(t *testing.T, o claimLabOptions) (*claimLab, string) {
	t.Helper()
	c := newClaimLabWith(t, o)
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	return c, c.soleTenant(t)
}

// N3: a wrong reset code never has an effect, whatever Idempotency-Key it carries;
// the reset's own retry needs the consumed code.
func TestServedResetWrongCodeWithAKnownKeyRevokesAndClearsNothing(t *testing.T) {
	c, tenant := claimedLab(t)
	jar := newJar()
	if st, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar}); st != http.StatusOK {
		t.Fatal("login")
	}
	// The administrator's last passphrase change used this key.
	const key = "change-key-known-to-attacker"
	c.stageLegacyCredential(t, tenant, claimUser, claimPass, api.LocalChangeDigest(key, claimUser), c.clock().Add(time.Second))
	c.issueResetLink(t, tenant, claimUser) // a live link exists, as after the host command
	// An attacker network over its sign-in budget.
	for i := 0; i < 31; i++ {
		c.login(t, "nobody.here", claimPass, from("203.0.113.200"))
	}
	if st, _, _ := c.login(t, claimUser, claimPass, from("203.0.113.200")); st != http.StatusTooManyRequests {
		t.Fatalf("premise: attacker not throttled: %d", st)
	}
	for _, ip := range []string{"203.0.113.201", "203.0.113.202"} {
		if st, _ := c.reset(t, []byte(wrongResetCode), claimUser, "whatever long enough", key, ip); st != http.StatusUnauthorized {
			t.Fatalf("a wrong reset code with a known key = %d, want 401", st)
		}
	}
	if st, _ := c.me(t, jar); st != http.StatusOK {
		t.Fatal("a wrong reset code revoked the administrator's session")
	}
	if st, _, _ := c.login(t, claimUser, claimPass, from("203.0.113.200")); st != http.StatusTooManyRequests {
		t.Fatalf("a wrong reset code cleared another network's sign-in throttle (login now %d)", st)
	}
	// The right code resets; a repeat of that very request is told so; a wrong code
	// with the same key afterwards does nothing.
	code := c.issueResetLink(t, tenant, claimUser)
	const rkey = "reset-key-1"
	if st, b := c.reset(t, code, claimUser, otherPass, rkey, "198.51.100.3"); st != http.StatusOK {
		t.Fatalf("reset = %d %s", st, b)
	}
	if st, b := c.reset(t, code, claimUser, otherPass, rkey, "198.51.100.3"); st != http.StatusOK {
		t.Fatalf("the reset's own retry = %d %s", st, b)
	}
	jar2 := newJar()
	if st, body, _ := c.login(t, claimUser, otherPass, postOpts{jar: jar2, headers: from("198.51.100.4").headers}); st != http.StatusOK {
		t.Fatalf("sign-in with the new passphrase = %d %s", st, body)
	}
	for _, ip := range []string{"203.0.113.203", "203.0.113.204"} {
		if st, _ := c.reset(t, []byte(wrongResetCode), claimUser, otherPass, rkey, ip); st != http.StatusUnauthorized {
			t.Fatalf("a wrong code with the reset's own key = %d, want 401", st)
		}
	}
	if st, _ := c.me(t, jar2); st != http.StatusOK {
		t.Fatal("a wrong code with the reset's own key revoked the new session")
	}
	// Another code with the same key is no retry either.
	other := c.issueResetLink(t, tenant, claimUser)
	if st, _ := c.reset(t, []byte(wrongResetCode), claimUser, otherPass, rkey, "203.0.113.205"); st != http.StatusUnauthorized {
		t.Fatal("a wrong code was taken for a retry while a live link exists")
	}
	_ = other
}

// A link for one account never resets another account's passphrase, and one
// valid link works exactly once however many requests race for it.
func TestServedResetLinkIsForOneAccountAndWorksOnceUnderConcurrency(t *testing.T) {
	c, tenant := claimedLabWith(t, claimLabOptions{maxHashes: 16})
	const second = "second.user"
	c.stageLegacyCredential(t, tenant, second, claimPass, "second-digest", c.clock())
	before, found, err := c.h.store.LocalCredentialFor(t.Context(), tenant, second)
	if err != nil || !found {
		t.Fatalf("second credential: %v %v", found, err)
	}
	code := c.issueResetLink(t, tenant, claimUser)
	if st, _ := c.reset(t, code, second, otherPass, "", "198.51.100.30"); st != http.StatusUnauthorized {
		t.Fatalf("a link issued for %s reset %s's passphrase: %d", claimUser, second, st)
	}
	after, _, _ := c.h.store.LocalCredentialFor(t.Context(), tenant, second)
	if string(after.SealedHash) != string(before.SealedHash) || after.ChangeDigest != before.ChangeDigest {
		t.Fatal("another account's credential changed")
	}
	// The link still resets the account it was issued for, once, under concurrency.
	const n = 8
	var wins, others atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := map[string]string{"X-Forwarded-For": fmt.Sprintf("198.51.100.%d", 100+i), "Idempotency-Key": fmt.Sprintf("race-%d", i)}
			b := fmt.Sprintf(`{"code":%q,"username":%q,"passphrase":%q}`, string(code), claimUser, fmt.Sprintf("a long passphrase number %d", i))
			st, _ := c.rawPost(t, "/auth/local/reset", b, h)
			switch st {
			case http.StatusOK:
				wins.Add(1)
			default:
				others.Add(1)
				if st != http.StatusUnauthorized {
					t.Errorf("a losing racer got %d, want 401", st)
				}
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || others.Load() != n-1 {
		t.Fatalf("one reset link: %d requests succeeded, %d refused, want 1 and %d", wins.Load(), others.Load(), n-1)
	}
}

func (c *claimLab) rawPost(t *testing.T, path, body string, headers map[string]string) (int, []byte) {
	t.Helper()
	st, b, _ := c.post(t, path, nil, postOpts{raw: body, headers: headers})
	return st, b
}

// A passphrase change or reset retires the account's device cookies (the
// credential epoch), and a change retires an outstanding reset link.
func TestServedResetRetiresDeviceCookiesAndAChangeRetiresResetLinks(t *testing.T) {
	c, tenant, jar := claimedLabWithDevice(t, claimLabOptions{})
	old := c.deviceCookie(t, jar)
	c.advance(time.Second)
	code := c.issueResetLink(t, tenant, claimUser)
	c.advance(time.Second)
	const resetPass = "a brand new long passphrase"
	if st, b := c.reset(t, code, claimUser, resetPass, "", "198.51.100.3"); st != http.StatusOK {
		t.Fatalf("reset = %d %s", st, b)
	}
	if real := c.freshNetworkGuesses(t, 40); real != api.LocalCookielessLimit {
		t.Fatalf("budget not spent: %d", real)
	}
	pre := c.dummies.Load()
	if st, _, _ := c.login(t, claimUser, resetPass, postOpts{headers: map[string]string{"Cookie": old.Name + "=" + old.Value, "X-Forwarded-For": "198.51.100.50"}}); st != http.StatusUnauthorized || c.dummies.Load() != pre+1 {
		t.Fatalf("a device cookie issued before the reset still opened the device path (status %d)", st)
	}
	// Host recovery restores access after the preceding check exhausted the budget.
	recovery := c.issueResetLink(t, tenant, claimUser)
	if st, b := c.reset(t, recovery, claimUser, resetPass, "restore-before-change", "198.51.100.3"); st != http.StatusOK {
		t.Fatalf("recover from exhausted budget = %d %s", st, b)
	}
	fresh := newJar()
	if st, body, _ := c.login(t, claimUser, resetPass, postOpts{jar: fresh}); st != http.StatusOK {
		t.Fatalf("new browser sign-in = %d %s", st, body)
	}
	site, _ := url.Parse(c.h.ts.URL)
	var csrf string
	for _, cookie := range fresh.Cookies(site) {
		if cookie.Name == "trstctl_csrf" {
			csrf = cookie.Value
		}
	}
	// A credential change supersedes an outstanding reset link.
	link := c.issueResetLink(t, tenant, claimUser)
	c.advance(time.Second)
	st, body, _ := c.post(t, "/api/v1/auth/local/passphrase", map[string]string{"current_passphrase": resetPass, "new_passphrase": claimPass}, postOpts{jar: fresh, headers: map[string]string{"X-CSRF-Token": csrf, "Idempotency-Key": "changed-after-reset"}})
	if st != http.StatusOK {
		t.Fatalf("change = %d %s", st, body)
	}
	if st, _ := c.reset(t, link, claimUser, "yet another long passphrase", "", "198.51.100.51"); st != http.StatusUnauthorized {
		t.Fatalf("a reset link issued before a passphrase change still worked: %d", st)
	}
}

// N5: a client that hangs up while the hash is being checked is still counted.
func TestServedHalfClosedSignInIsStillCounted(t *testing.T) {
	c := newClaimLabWith(t, claimLabOptions{local: func(l *api.LocalSignInConfig) {
		orig := l.Open
		l.Open = func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
			b, err := orig(ctx, tenantID, sealed, aad)
			time.Sleep(300 * time.Millisecond) // stands in for production Argon2id time
			return b, err
		}
	}})
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	tenant := c.soleTenant(t)
	u, _ := url.Parse(c.h.ts.URL)
	const src = "203.0.113.77"
	body := `{"username":"` + claimUser + `","passphrase":"` + otherPass + `"}`
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	req := "POST /auth/local/login HTTP/1.1\r\nHost: " + u.Host + "\r\nOrigin: " + c.h.ts.URL +
		"\r\nContent-Type: application/json\r\nX-Forwarded-For: " + src +
		"\r\nContent-Length: " + fmt.Sprint(len(body)) + "\r\nConnection: close\r\n\r\n" + body
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = conn.(*net.TCPConn).CloseWrite() // the server's request context ends here
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err == nil {
		_ = resp.Body.Close()
	}
	_ = conn.Close()
	var failures, srcRows, budget int
	if err := c.h.store.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(t.Context(), `SELECT failures FROM local_signin_attempts WHERE scope='account_pair' AND key LIKE '%|n|`+src+`'`).Scan(&failures); err != nil {
			return err
		}
		if err := tx.QueryRow(t.Context(), `SELECT count(*) FROM local_signin_attempts WHERE scope='login_source' AND key=$1`, src).Scan(&srcRows); err != nil {
			return err
		}
		return tx.QueryRow(t.Context(), `SELECT coalesce(sum(failures),0) FROM local_signin_attempts WHERE scope='account_global'`).Scan(&budget)
	}); err != nil {
		t.Fatal(err)
	}
	if failures != 1 || srcRows != 1 || budget != 1 {
		t.Fatalf("a hung-up sign-in left pair failures=%d, login_source rows=%d, budget spent=%d; want 1, 1, 1", failures, srcRows, budget)
	}
}

// N6: every sign-in, a known name or not, does one key-custody open; and when
// custody fails the answer is 503 and nothing is counted.
func TestServedSignInCustodyIsTheSameForEveryNameAndAFailureCountsNothing(t *testing.T) {
	var opens atomic.Int32
	var failOpen atomic.Bool
	c := newClaimLabWith(t, claimLabOptions{local: func(l *api.LocalSignInConfig) {
		orig := l.Open
		l.Open = func(ctx context.Context, tenantID string, sealed, aad []byte) ([]byte, error) {
			opens.Add(1)
			if failOpen.Load() {
				return nil, fmt.Errorf("custody unavailable")
			}
			return orig(ctx, tenantID, sealed, aad)
		}
	}})
	if st, body, _ := c.claim(t, c.readLinkSecret(t), claimUser, claimPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	tenant := c.soleTenant(t)
	for i, name := range []string{claimUser, "nobody.here", "x", "also.nobody"} {
		pre := opens.Load()
		if st, _, _ := c.login(t, name, otherPass, from(fmt.Sprintf("203.0.113.%d", 10+i))); st != http.StatusUnauthorized {
			t.Fatalf("%q = %d", name, st)
		}
		if got := opens.Load() - pre; got != 1 {
			t.Fatalf("%q did %d key-custody opens, want exactly 1 (a known and an unknown name must cost the same)", name, got)
		}
	}
	count := func(q string, args ...any) int {
		var n int
		if err := c.h.store.WithTenant(t.Context(), tenant, func(tx pgx.Tx) error { return tx.QueryRow(t.Context(), q, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	pairs := func(name string) int {
		return count(`SELECT count(*) FROM local_signin_attempts WHERE scope='account_pair' AND starts_with(key, $1)`, privacy.SubjectRef(tenant, name)+"|")
	}
	for _, name := range []string{claimUser, "nobody.here"} {
		if pairs(name) == 0 {
			t.Fatalf("%q left no per-network counter: a known and an unknown name must cost the same database work", name)
		}
	}
	// Custody fails: 503 for known and unknown names, nothing counted, nothing reserved.
	failOpen.Store(true)
	budgetBefore := count(`SELECT coalesce(sum(failures),0) FROM local_signin_attempts WHERE scope='account_global' AND key=$1`, privacy.SubjectRef(tenant, claimUser))
	failuresBefore := count(`SELECT coalesce(sum(failures),0) FROM local_signin_attempts WHERE scope='login_source'`)
	for _, name := range []string{claimUser, "nobody.here"} {
		if st, _, _ := c.login(t, name, claimPass, from("198.51.100.99")); st != http.StatusServiceUnavailable {
			t.Fatalf("custody failure for %q = %d, want 503", name, st)
		}
	}
	if got := count(`SELECT coalesce(sum(failures),0) FROM local_signin_attempts WHERE scope='account_global' AND key=$1`, privacy.SubjectRef(tenant, claimUser)); got != budgetBefore {
		t.Fatalf("a custody failure spent the cookieless budget (%d -> %d)", budgetBefore, got)
	}
	if got := count(`SELECT coalesce(sum(failures),0) FROM local_signin_attempts WHERE scope='login_source'`); got != failuresBefore {
		t.Fatalf("a custody failure counted as a wrong passphrase (%d -> %d)", failuresBefore, got)
	}
	failOpen.Store(false)
	if st, body, _ := c.login(t, claimUser, claimPass, from("198.51.100.99")); st != http.StatusOK {
		t.Fatalf("after custody came back, the same network = %d %s (a custody failure must leave no backoff or reservation)", st, body)
	}
}

// N7 and the loopback rule are unit-tested in the api and store packages; this
// is the served half of N8: a request that carries a forwarding header is not
// from the host, whoever the proxy is.
func TestServedClaimLoopbackOnlyNeverBelievesAHeaderOrAProxy(t *testing.T) {
	for _, untrusted := range []bool{false, true} {
		c := newClaimLabWith(t, claimLabOptions{untrustedProxy: untrusted, local: func(l *api.LocalSignInConfig) { l.ClaimLoopbackOnly = true }})
		code := c.readLinkSecret(t)
		for name, h := range map[string]map[string]string{
			"X-Forwarded-For names a remote client": {"X-Forwarded-For": "203.0.113.9"},
			"X-Forwarded-For claims loopback":       {"X-Forwarded-For": "127.0.0.1"},
			"Forwarded":                             {"Forwarded": "for=203.0.113.9"},
			"X-Real-IP":                             {"X-Real-IP": "203.0.113.9"},
		} {
			if st, _, _ := c.claim(t, code, claimUser, claimPass, postOpts{headers: h}); st != http.StatusForbidden {
				t.Fatalf("untrusted proxy=%v, %s: claim = %d, want 403", untrusted, name, st)
			}
		}
		if st, body, _ := c.claim(t, code, claimUser, claimPass, postOpts{}); st != http.StatusOK {
			t.Fatalf("untrusted proxy=%v: the claim from the host = %d %s", untrusted, st, body)
		}
	}
}

// N9: a pre-seeded setup secret that is not random is refused at startup, with a
// clear error; a short one and a well-formed random one behave as before.
func TestPreseededSetupSecretMustLookRandom(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, content := range map[string]string{
		"zeros":   "00000-00000-00000-00000-000000",
		"repeats": "ABABA-BABAB-ABABA-BABAB-ABABAB",
		"short":   "ABCDE-FGHJK",
	} {
		got, err := readPreseededSecret(write(name, content))
		if err == nil || !strings.Contains(err.Error(), "setup.secret_file") {
			t.Errorf("%s: a weak pre-seeded secret was accepted (%q, %v)", name, got, err)
		}
	}
	canonical, err := firstrun.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := readPreseededSecret(write("good", string(firstrun.Group(canonical)))); err != nil || string(got) != string(canonical) {
		t.Fatalf("a random pre-seeded secret was refused: %v", err)
	}
}
