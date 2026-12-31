// SPDX-License-Identifier: BUSL-1.1

package cmdbsync

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ServiceNow documents Retry-After in positive seconds. Clamp before converting
// to nanoseconds so a long wait cannot wrap into a time in the past.
func TestFidelity23RetryAfterCannotOverflow(t *testing.T) {
	for _, seconds := range []string{"90", "86400", "86401", "9223372037", "9223372036854775807"} {
		t.Run(seconds, func(t *testing.T) {
			want := 24 * time.Hour
			if seconds == "90" {
				want = 90 * time.Second
			}
			c := &client{now: time.Now}
			got := c.wait(http.Header{"Retry-After": {seconds}})
			if got != want {
				t.Fatalf("Retry-After=%s produced %s; expected %s", seconds, got, want)
			}
		})
	}
}

// Call the target directly, without the production ServiceNow client. Each
// configured authentication profile must accept its own credential, reject
// another profile and distinguish authentication failure from a write ACL.
func TestFidelity23StandInAuthenticationProfiles(t *testing.T) {
	for _, profile := range []string{AuthBasic, AuthAPIKey, AuthBearer} {
		t.Run(profile, func(t *testing.T) {
			s := startStandIn(t, "127.0.0.1:0")
			s.authProfile = profile
			do := func(method, auth, credential string, want int) {
				t.Helper()
				r := httptest.NewRequest(method, tableRoute, strings.NewReader(`{"name":"synthetic"}`))
				r.Header.Set("Accept", "application/json")
				r.Header.Set("Content-Type", "application/json")
				switch auth {
				case AuthBasic:
					r.SetBasicAuth(s.username, credential)
				case AuthAPIKey:
					r.Header.Set("x-sn-apikey", credential)
				case AuthBearer:
					r.Header.Set("Authorization", "Bearer "+credential)
				}
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s with %s profile returned %d; expected %d", method, auth, w.Code, want)
				}
			}
			do("GET", profile, s.password, 200)
			do("POST", profile, "incorrect-synthetic-credential", 401)
			do("POST", "", "", 401)
			other := AuthBasic
			if profile == AuthBasic {
				other = AuthBearer
			}
			do("POST", other, s.password, 401)
			s.mayWrite = false
			do("GET", profile, s.password, 200)
			do("POST", profile, s.password, 403)
			if s.written() != 0 || len(s.all()) != 0 {
				t.Fatal("an authentication or ACL refusal changed the target")
			}
			s.mayWrite = true
			do("POST", profile, s.password, 201)
			if s.written() != 1 || len(s.all()) != 1 {
				t.Fatal("the valid retry did not create exactly one target record")
			}
		})
	}
}
