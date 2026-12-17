// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/privacy"
	"trstctl.com/trstctl/internal/store"
)

// Enrolling a second sign-in method requires the same recently authenticated
// browser all the way through the ceremony. Recovery retires its authority.
func TestServedPasskeyEnrollmentBeginAndAccountRecovery(t *testing.T) {
	c, tenant := claimedLab(t)
	jar := newJar()
	u, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	origin := "http://localhost:" + u.Port()
	headers := map[string]string{"Host": "localhost:" + u.Port(), "Origin": origin, "Idempotency-Key": uuid.NewString()}
	if status, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar, headers: headers}); status != http.StatusOK {
		t.Fatalf("local sign-in returned %d", status)
	}
	u.Host = headers["Host"]
	for _, ck := range jar.Cookies(u) {
		if ck.Name == "trstctl_csrf" {
			headers["X-CSRF-Token"] = ck.Value
		}
	}
	const path = "/auth/local/passkey/register/"
	begin := func() (int, []byte) {
		t.Helper()
		st, body, _ := c.post(t, path+"begin", struct{}{}, postOpts{headers: headers, jar: jar})
		return st, body
	}
	st, first := begin()
	if st != http.StatusOK {
		t.Fatalf("enrollment begin returned %d", st)
	}
	var opts struct {
		ID  string `json:"challenge_id"`
		Key struct {
			RP struct {
				ID string `json:"id"`
			} `json:"rp"`
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(first, &opts); err != nil || opts.ID == "" || opts.Key.RP.ID != "localhost" || opts.Key.Challenge == "" {
		t.Fatalf("invalid registration options: %v", err)
	}
	if st, retry := begin(); st != http.StatusOK || !bytes.Equal(first, retry) {
		t.Fatalf("enrollment retry changed the options; status %d", st)
	}
	c.advance(16 * time.Minute)
	if st, _ := begin(); st != http.StatusUnauthorized {
		t.Fatalf("old sign-in began enrollment: %d", st)
	}
	code := c.issueResetLink(t, tenant, claimUser)
	if st, _ := c.reset(t, code, claimUser, otherPass, "passkey-host-recovery", "198.51.100.40"); st != http.StatusOK {
		t.Fatalf("local recovery returned %d", st)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.h.ts.URL+"/auth/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = headers["Host"]
	resp, err := (&http.Client{Jar: jar}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode == http.StatusOK {
		t.Fatal("the original session survived host recovery")
	}
	headers["Idempotency-Key"] = opts.ID
	if st, _, hdr := c.post(t, path+"finish", map[string]any{"challenge_id": opts.ID, "credential": struct{}{}}, postOpts{headers: headers, jar: jar}); st != http.StatusUnauthorized || len(hdr.Values("Set-Cookie")) != 0 {
		t.Fatalf("recovered enrollment received status %d or minted a new cookie", st)
	}
	if st, _, _ := c.login(t, claimUser, otherPass, postOpts{}); st != http.StatusOK {
		t.Fatalf("replacement passphrase sign-in returned %d", st)
	}

}

func TestServedPasskeyReauthenticationBindsBrowser(t *testing.T) {
	c, _ := claimedLab(t)
	u, err := url.Parse(c.h.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	u.Host = "localhost:" + u.Port()
	headers := map[string]string{
		"Host": u.Host, "Origin": u.Scheme + "://" + u.Host,
		"Idempotency-Key":        uuid.NewString(),
		"X-Trstctl-Passkey-Flow": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
	}
	first, second := newJar(), newJar()
	for _, jar := range []http.CookieJar{first, second} {
		if st, _, _ := c.login(t, claimUser, claimPass, postOpts{jar: jar, headers: headers}); st != http.StatusOK {
			t.Fatalf("initial login = %d", st)
		}
	}
	begin := func(jar http.CookieJar, want int) []byte {
		t.Helper()
		st, b, _ := c.post(t, "/auth/local/passkey/login/begin", struct{}{}, postOpts{jar: jar, headers: headers})
		if st != want {
			t.Fatalf("passkey begin returned %d, want %d", st, want)
		}
		return b
	}
	ordinary := begin(nil, http.StatusOK)
	headers["X-Trstctl-Reauthenticate"] = "1"
	begin(nil, http.StatusUnauthorized)
	begin(first, http.StatusForbidden)
	for _, jar := range []http.CookieJar{first, second} {
		for _, ck := range jar.Cookies(u) {
			if ck.Name == "trstctl_csrf" {
				headers["X-CSRF-Token"] = ck.Value
			}
		}
		fresh := begin(jar, http.StatusOK)
		if !bytes.Equal(fresh, begin(jar, http.StatusOK)) || bytes.Equal(ordinary, fresh) {
			t.Fatal("challenge was not stable within a session or crossed session boundaries")
		}
		ordinary = fresh
	}
}

func TestServerFixtureClearsPasskeyChallengesAndRetirement(t *testing.T) {
	st := newServerTestStore(t)
	ctx := t.Context()
	const tenant = servedTestTenant
	scope := store.PasskeyScope{Purpose: "login", RPID: "localhost", Origin: "https://localhost", Binding: bytes.Repeat([]byte{3}, 32)}
	if _, err := st.BeginPasskeyChallenge(ctx, tenant, scope, uuid.NewString(), nil); err != nil {
		t.Fatal(err)
	}
	if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		return st.RevokeLocalPasskeysTx(ctx, tx, tenant, privacy.SubjectRef(tenant, "departing-admin"), 5)
	}); err != nil {
		t.Fatal(err)
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := st.SystemPool().QueryRow(ctx, `SELECT
            (SELECT count(*) FROM webauthn_challenges WHERE tenant_id=$1) +
            (SELECT count(*) FROM local_passkey_revocations WHERE tenant_id=$1)`, tenant).Scan(&n); err != nil || n != want {
			t.Fatalf("fixture has %d challenge and revocation records, want %d: %v", n, want, err)
		}
	}
	count(2)
	resetServerTestStore(t, st)
	count(0)
}
