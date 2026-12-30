// SPDX-License-Identifier: BUSL-1.1

package acmekey

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestProfiledOrderKeepsAuthorityDecision(t *testing.T) {
	const fresh, retry = "ZnJlc2g", "cmV0cnk"
	const badNonce = "urn:ietf:params:acme:error:badNonce"
	for _, tc := range []struct {
		name                    string
		status                  int
		problem, nonce, profile string
		attempts                int
		wait                    time.Duration
	}{
		{"confirmed", 201, "", "", "short", 1, 0},
		{"different profile", 201, "", "", "other", 1, 0},
		{"unconfirmed", 201, "", "", "", 1, 0},
		{"nonce refused once", 400, badNonce, retry, "short", 2, 0},
		{"missing replacement nonce", 400, badNonce, "", "", 1, 0},
		{"same nonce", 400, badNonce, fresh, "", 1, 0},
		{"other refusal", 400, "urn:ietf:params:acme:error:invalidProfile", retry, "", 1, 0},
		{"rate limited", 429, "urn:ietf:params:acme:error:rateLimited", retry, "", 1, 87 * time.Second},
		{"service unavailable", 503, "", retry, "", 1, 87 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var posts, heads int
			var firstPayload string
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				res := &http.Response{StatusCode: 200, Request: r, Header: make(http.Header)}
				var body string
				switch r.Method + " " + r.URL.Path {
				case "GET /directory":
					body = `{"newNonce":"https://acme.test/nonce","newAccount":"https://acme.test/account","newOrder":"https://acme.test/order","meta":{"profiles":{"short":"https://acme.test/short"}}}`
				case "HEAD /nonce":
					heads++
					res.Header.Set("Replay-Nonce", fresh)
				case "POST /order":
					posts++
					if posts > tc.attempts {
						t.Fatal("unexpected extra order")
					}
					var envelope struct{ Protected, Payload, Signature string }
					if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
						t.Fatal(err)
					}
					_ = r.Body.Close()
					var h struct{ Nonce, Kid, URL string }
					b, err := base64.RawURLEncoding.DecodeString(envelope.Protected)
					if err != nil || json.Unmarshal(b, &h) != nil {
						t.Fatal("invalid protected header")
					}
					var payload struct{ Profile string }
					b, err = base64.RawURLEncoding.DecodeString(envelope.Payload)
					if err != nil || json.Unmarshal(b, &payload) != nil || payload.Profile != "short" || h.Kid != "https://acme.test/acct/1" || h.URL != r.URL.String() || envelope.Signature == "" {
						t.Fatal("lost profile, signature, account or endpoint")
					}
					if posts == 1 {
						if h.Nonce != fresh {
							t.Fatal("wrong initial nonce")
						}
						firstPayload = envelope.Payload
					} else if h.Nonce != retry || firstPayload != envelope.Payload {
						t.Fatal("retry lost nonce or changed the order")
					}
					if posts == 1 && tc.status != 201 {
						res.StatusCode = tc.status
						res.Header.Set("Replay-Nonce", tc.nonce)
						if tc.wait != 0 {
							res.Header.Set("Retry-After", "87")
						}
						body = `{"type":"` + tc.problem + `","detail":"refused"}`
						if tc.status == 503 {
							body = "temporarily unavailable"
						}
					} else {
						res.StatusCode = 201
						res.Header.Set("Location", "https://acme.test/order/1")
						body = `{"status":"ready","finalize":"https://acme.test/finalize/1"`
						if tc.profile != "" {
							body += `,"profile":"` + tc.profile + `"`
						}
						body += "}"
					}
				default:
					t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				res.Body = io.NopCloser(strings.NewReader(body))
				return res, nil
			})}
			d, err := newLocalDriverWithHTTPClient("https://acme.test/directory", nil, client)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.Destroy)
			d.client.KID = "https://acme.test/acct/1"
			order, err := d.WithProfile("short").authorizeOrder(t.Context(), []string{"svc.example.test"})
			if heads != 1 || posts != tc.attempts {
				t.Fatalf("nonce requests %d and order attempts %d, want 1 and %d, error %v", heads, posts, tc.attempts, err)
			}
			if tc.profile == "short" {
				if err != nil || order == nil || order.Profile != "short" {
					t.Fatalf("expected confirmed profile in order, got %+v %v", order, err)
				}
				return
			}
			if err == nil || order != nil {
				t.Fatal("accepted an unconfirmed or refused order")
			}
			if tc.status != 201 {
				var problem *acme.Error
				if !errors.As(err, &problem) || problem.StatusCode != tc.status || problem.ProblemType != tc.problem {
					t.Fatalf("lost refusal status or problem type: %v", err)
				}
			}
			if wait, _, ok := ComeBackLater(err); ok != (tc.wait != 0) || wait != tc.wait {
				t.Fatalf("wait %s (%v), want %s", wait, ok, tc.wait)
			}
		})
	}
}

// RFC 8555 sections 6.5 and 6.5.1. No invalid or ambiguous nonce may
// reach the signer. An endlessly refusing CA must not keep a worker busy.
func TestProfiledOrderBoundsNonceRetries(t *testing.T) {
	const fresh = "ZnJlc2g"
	const refusal = `{"type":"urn:ietf:params:acme:error:badNonce"}`
	for _, tc := range []struct {
		name                 string
		initial, replacement []string
		body                 string
		wantPosts            int
	}{
		{"invalid first nonce", []string{"a+b="}, nil, refusal, 0},
		{"duplicate first nonce", []string{fresh, "bmV4dA"}, nil, refusal, 0},
		{"invalid replacement", []string{fresh}, []string{"bmV4dA=="}, refusal, 1},
		{"duplicate replacement", []string{fresh}, []string{"bmV4dA", "b3RoZXI"}, refusal, 1},
		{"partial refusal", []string{fresh}, []string{"bmV4dA"}, refusal + "!", 1},
		{"oversized refusal", []string{fresh}, []string{"bmV4dA"}, refusal + strings.Repeat(" ", 64<<10), 1},
		{"never accepted", []string{fresh}, nil, refusal, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			posts, heads := 0, 0
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				res := &http.Response{Request: r, Header: make(http.Header), Body: http.NoBody}
				switch r.Method + " " + r.URL.Path {
				case "HEAD /nonce":
					heads++
					res.StatusCode = http.StatusOK
					res.Header["Replay-Nonce"] = tc.initial
				case "POST /order":
					posts++
					if posts > tc.wantPosts {
						t.Fatal("unexpected request with an unusable nonce or spent retry budget")
					}
					res.StatusCode = http.StatusBadRequest
					if tc.replacement == nil {
						res.Header.Set("Replay-Nonce", base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(posts))))
					} else {
						res.Header["Replay-Nonce"] = tc.replacement
					}
					res.Body = io.NopCloser(strings.NewReader(tc.body))
				default:
					t.Fatalf("unexpected path %s", r.URL.Path)
				}
				return res, nil
			})}
			d, err := newLocalDriverWithHTTPClient("https://acme.test/directory", nil, client)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(d.Destroy)
			d.client.KID = "https://acme.test/acct/1"
			res, err := d.postJWS(t.Context(), acme.Directory{NonceURL: "https://acme.test/nonce"}, "https://acme.test/order", []byte(`{"profile":"short"}`))
			if res != nil {
				_ = res.Body.Close()
			}
			if err == nil || res != nil || heads != 1 || posts != tc.wantPosts {
				t.Fatalf("heads %d, posts %d (want %d), error %v", heads, posts, tc.wantPosts, err)
			}
		})
	}
}
