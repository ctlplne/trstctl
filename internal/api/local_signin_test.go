// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"

	"trstctl.com/trstctl/internal/crypto"
)

var fastHash = crypto.Argon2idParams{MemoryKiB: 64, Iterations: 1, Parallelism: 1}

func TestLocalHashPoolIsBoundedAndAnswersBusyWithoutWaiting(t *testing.T) {
	a := &API{localSignIn: newLocalSignIn(&LocalSignInConfig{MaxConcurrentHashes: 2, HashParams: fastHash,
		Seal: func(_ context.Context, _ string, plaintext, _ []byte) ([]byte, error) {
			return append([]byte("sealed:"), plaintext...), nil
		}})}
	first := a.localSignIn.acquire()
	second := a.localSignIn.acquire()
	if !first || !second {
		t.Fatal("the two configured slots were not free")
	}
	if a.localSignIn.acquire() {
		t.Fatal("a third slot was granted over the bound")
	}
	// With the pool full, hashing reports busy at once; it does not queue.
	if _, busy, err := a.hashAndSealPassphrase(context.Background(), "tenant", "alice", []byte("a long enough passphrase")); !busy || err != nil {
		t.Fatalf("busy=%v err=%v, want busy", busy, err)
	}
	rec := httptest.NewRecorder()
	a.writeHashBusy(rec)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("busy answer = %d %v", rec.Code, rec.Header())
	}
	a.localSignIn.release()
	if hash, busy, err := a.hashAndSealPassphrase(context.Background(), "tenant", "alice", []byte("a long enough passphrase")); busy || err != nil || !strings.HasPrefix(string(hash.SealedHash), "sealed:$argon2id$") {
		t.Fatalf("after a release: event ID present=%v busy=%v err=%v", hash.EventID != "", busy, err)
	}
	a.localSignIn.release()
	if !a.localSignIn.acquire() {
		t.Fatal("slots leaked")
	}
}

func TestLocalDummyHashUsesTheConfiguredParameters(t *testing.T) {
	l := newLocalSignIn(&LocalSignInConfig{HashParams: fastHash})
	if len(l.dummy) == 0 {
		t.Fatal("no stand-in hash")
	}
	if ok, err := crypto.VerifyArgon2id(l.dummy, []byte("not the seed")); err != nil || ok {
		t.Fatalf("stand-in verified a guess: %v %v", ok, err)
	}
	if !strings.Contains(string(l.dummy), "m=64,t=1,p=1") {
		t.Fatalf("stand-in parameters differ from the real ones: %s", l.dummy)
	}
}

func TestLocalPassphrasePolicy(t *testing.T) {
	for pass, ok := range map[string]bool{
		"correct horse battery":   true,
		"twelve chars":            true,
		"short":                   false,
		"elevenchars":             false,
		"            ":            false,
		"first.admin.first.admin": true,
		"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\xf7\xf6\xf5\xf4": false,
	} {
		if err := checkPassphrase([]byte(pass), "someone"); (err == nil) != ok {
			t.Errorf("checkPassphrase(%q) = %v, want ok=%v", pass, err, ok)
		}
	}
	if err := checkPassphrase([]byte("First.Admin.User"), "first.admin.user"); err == nil {
		t.Error("a passphrase equal to the user name was accepted")
	}
	if err := checkPassphrase([]byte(strings.Repeat("a", maxPassphraseBytes+1)), "x"); err == nil {
		t.Error("an over-long passphrase was accepted")
	}
}

func TestLocalUsernameNormalizes(t *testing.T) {
	for in, want := range map[string]string{" Admin.One ": "admin.one", "a@b-c_d": "a@b-c_d"} {
		if got, ok := localUsername(in); !ok || got != want {
			t.Errorf("localUsername(%q) = %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "ab", "has space", "semi;colon", "ünï", strings.Repeat("a", 65), "trstctl:system"} {
		if _, ok := localUsername(bad); ok {
			t.Errorf("localUsername(%q) accepted", bad)
		}
	}
}

func TestPreSessionCSRFCases(t *testing.T) {
	// The Host check is its own test; here the server's public origin is the test host.
	a := &API{localSignIn: &localSignIn{cfg: LocalSignInConfig{PublicOrigin: "http://trstctl.test"}}}
	req := func(mut func(*http.Request)) int {
		r := httptest.NewRequest(http.MethodPost, "http://trstctl.test/auth/local/login", strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://trstctl.test")
		mut(r)
		w := httptest.NewRecorder()
		if a.requireSameOriginJSON(w, r) {
			return http.StatusOK
		}
		return w.Code
	}
	cases := []struct {
		name string
		mut  func(*http.Request)
		want int
	}{
		{"same origin", func(*http.Request) {}, 200},
		{"same origin with header", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }, 200},
		{"cross origin", func(r *http.Request) { r.Header.Set("Origin", "http://evil.test") }, 403},
		{"port differs", func(r *http.Request) { r.Header.Set("Origin", "http://trstctl.test:8443") }, 403},
		{"scheme differs", func(r *http.Request) { r.Header.Set("Origin", "https://trstctl.test") }, 403},
		{"origin with path", func(r *http.Request) { r.Header.Set("Origin", "http://trstctl.test/x") }, 403},
		{"null", func(r *http.Request) { r.Header.Set("Origin", "null") }, 403},
		{"none", func(r *http.Request) { r.Header.Del("Origin") }, 403},
		{"same-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }, 403},
		{"cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		{"form", func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }, 415},
		{"plain", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, 415},
		{"missing type", func(r *http.Request) { r.Header.Del("Content-Type") }, 415},
		{"json with charset", func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }, 200},
	}
	for _, c := range cases {
		if got := req(c.mut); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	// Without server.public_origin the default check applies: the Origin must be
	// the scheme this deployment serves and the request's own Host.
	d := &API{localSignIn: &localSignIn{}}
	defReq := func(origin, host string, secure bool) bool {
		d.auth = &AuthConfig{Secure: secure}
		r := httptest.NewRequest(http.MethodPost, "http://"+host+"/auth/local/login", nil)
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		return d.sameOrigin(r)
	}
	for name, tc := range map[string]struct {
		origin, host string
		secure, want bool
	}{
		"default same origin":          {"http://127.0.0.1:8443", "127.0.0.1:8443", false, true},
		"default host differs":         {"http://evil.test", "127.0.0.1:8443", false, false},
		"default port differs":         {"http://127.0.0.1:9", "127.0.0.1:8443", false, false},
		"default scheme differs":       {"https://127.0.0.1:8443", "127.0.0.1:8443", false, false},
		"default no origin":            {"", "127.0.0.1:8443", false, false},
		"default null origin":          {"null", "127.0.0.1:8443", false, false},
		"default tls needs https":      {"http://trstctl.test", "trstctl.test", true, false},
		"default tls same origin":      {"https://trstctl.test", "trstctl.test", true, true},
		"default origin with userinfo": {"http://u@127.0.0.1:8443", "127.0.0.1:8443", false, false},
	} {
		if got := defReq(tc.origin, tc.host, tc.secure); got != tc.want {
			t.Errorf("%s: sameOrigin = %v, want %v", name, got, tc.want)
		}
	}
	// Under TLS the origin must be https.
	s := &API{auth: &AuthConfig{Secure: true}}
	r := httptest.NewRequest(http.MethodPost, "https://trstctl.test/x", nil)
	r.Header.Set("Origin", "http://trstctl.test")
	if s.sameOrigin(r) {
		t.Error("an http origin passed on a TLS install")
	}
	r.Header.Set("Origin", "https://trstctl.test")
	if !s.sameOrigin(r) {
		t.Error("the https origin was refused on a TLS install")
	}
}

func TestClaimDigestBindsKeyUserAndCodeButNotThePassphrase(t *testing.T) {
	code := []byte("ABCDE-FGHJK-MNPQR-STVWX-YZ0123")
	base := claimDigest("key-1", "admin", code)
	if base != claimDigest("key-1", "admin", []byte("abcde fghjk mnpqr stvwx yz0123")) {
		t.Error("renderings of the same code differ")
	}
	for name, d := range map[string]string{
		"key":  claimDigest("key-2", "admin", code),
		"user": claimDigest("key-1", "admin2", code),
		"code": claimDigest("key-1", "admin", []byte("ZZZZZ-FGHJK-MNPQR-STVWX-YZ0123")),
	} {
		if d == base {
			t.Errorf("digest ignores the %s", name)
		}
	}
	if len(base) != 64 {
		t.Errorf("digest length %d", len(base))
	}
}

func FuzzSetupClaimBody(f *testing.F) {
	for _, s := range []string{
		`{"code":"ABCDE-FGHJK-MNPQR-STVWX-YZ0123","username":"admin","passphrase":"correct horse battery"}`,
		`{"code":"","username":"","passphrase":""}`, `{}`, `[]`, `null`, `{"code":1}`,
		`{"code":"a\u0000b","username":"x","passphrase":"\ud800"}`, `{"unknown":true}`,
		`{"code":"x","username":"y","passphrase":"z"} trailing`,
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		r := httptest.NewRequest(http.MethodPost, "/setup/claim", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		var req setupClaimRequest
		err := decodeLDAPAuthBody(httptest.NewRecorder(), r, &req)
		if err == nil {
			// Whatever decoded must be policy-checkable without panicking.
			name, _ := localUsername(req.Username)
			_ = checkPassphrase(req.Passphrase, name)
			_ = claimDigest("k", name, req.Code)
		}
		req.Code.wipe()
		req.Passphrase.wipe()
		for _, b := range req.Passphrase {
			if b != 0 {
				t.Fatal("wipe left a byte")
			}
		}
	})
}

func FuzzLocalLoginBody(f *testing.F) {
	for _, s := range []string{
		`{"username":"admin","passphrase":"correct horse battery"}`, `{"username":"","passphrase":""}`,
		`{}`, `[]`, `{"username":5}`, `{"username":"a","passphrase":"\u0000"}`, `{"username":"a","passphrase":null}`,
		`{"username":"a","passphrase":"b","extra":1}`, "{\"username\":\"a\",\"passphrase\":\"\xff\"}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, body string) {
		r := httptest.NewRequest(http.MethodPost, "/auth/local/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		var req localLoginRequest
		if err := decodeLDAPAuthBody(httptest.NewRecorder(), r, &req); err == nil {
			name, _ := localUsername(req.Username)
			_ = checkPassphrase(req.Passphrase, name)
		}
		req.Passphrase.wipe()
		for _, b := range req.Passphrase {
			if b != 0 {
				t.Fatal("wipe left a byte")
			}
		}
	})
}

func TestLocalCredentialVerifierUsesItsRecordedSource(t *testing.T) {
	ctx := context.Background()
	var openedAAD []byte
	a := &API{localSignIn: newLocalSignIn(&LocalSignInConfig{HashParams: fastHash,
		Open: func(_ context.Context, _ string, sealed, aad []byte) ([]byte, error) {
			openedAAD = append([]byte(nil), aad...)
			return append([]byte(nil), sealed...), nil
		}})}
	for _, tc := range []struct {
		name string
		cred store.LocalCredential
		ok   bool
	}{
		{"legacy", store.LocalCredential{SourceSchema: 1, Hash: "legacy-fixture"}, true},
		{"original seal", store.LocalCredential{SourceSchema: 2, SealedHash: []byte("sealed-fixture")}, true},
		{"event-bound seal", store.LocalCredential{SourceSchema: 3, SourceEventID: "event-a", SealedHash: []byte("sealed-fixture")}, true},
		{"missing event identity", store.LocalCredential{SourceSchema: 3, SealedHash: []byte("sealed-fixture")}, false},
		{"missing sealed verifier", store.LocalCredential{SourceSchema: 2, Hash: "legacy-fixture"}, false},
		{"ambiguous legacy record", store.LocalCredential{SourceSchema: 1, Hash: "legacy-fixture", SealedHash: []byte("sealed-fixture")}, false},
		{"unknown source", store.LocalCredential{SourceSchema: 4, Hash: "legacy-fixture"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			openedAAD = nil
			got, err := a.credentialHash(ctx, "tenant", "alice", tc.cred)
			if (err == nil) != tc.ok || (len(got) > 0) != tc.ok {
				t.Fatalf("credential availability=%v error=%v", len(got) > 0, err)
			}
			if tc.ok && tc.cred.SourceSchema >= 2 {
				want, err := projections.LocalCredentialSealAAD("tenant", "alice", tc.cred.SourceSchema, tc.cred.SourceEventID)
				if err != nil || !bytes.Equal(openedAAD, want) {
					t.Fatal("verification did not use the event's seal binding")
				}
			} else if len(openedAAD) > 0 {
				t.Fatal("opened a credential without a valid sealed source")
			}
		})
	}
}
