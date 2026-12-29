// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/orchestrator"
)

const mutationBindingSecretSentinel = "credential-sentinel-must-never-cross-binding" // #nosec G101 -- fabricated fixture credential/identifier; the test needs the shape, no value is real (CWE-798)

func TestC0005PreviouslyClaimedColonKeyReplaysOnlyItsExactRequest(t *testing.T) {
	const (
		tenant = "11111111-1111-1111-1111-111111111111"
		key    = "client:legacy-retry"
	)
	idem := orchestrator.NewMemoryIdempotency()
	a := New(nil, idem, nil)
	request := func(subject string) *http.Request {
		r := mutationBindingRequestWithBody(subject, http.MethodPost, "/test/mutations/owners", `{"name":"payments"}`)
		r.Header.Set("Idempotency-Key", key)
		return r
	}
	first := request("operator-a")
	binding, _, err := mutationRequestBindingLimit(first, "operator-a", defaultRESTJSONBodyLimit)
	if err != nil {
		t.Fatal(err)
	}
	oldResponse, err := json.Marshal(cachedResponse{Status: http.StatusCreated, Body: json.RawMessage(`{"owner":"payments"}`), Binding: binding})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := idem.DoBound(t.Context(), tenant, key, binding, func(context.Context) ([]byte, error) { return oldResponse, nil }); err != nil {
		t.Fatal(err)
	}
	replay := httptest.NewRecorder()
	a.mutate(replay, request("operator-a"), key, func(context.Context, string) (int, any, error) {
		t.Fatal("legacy replay executed the mutation again")
		return 0, nil, nil
	})
	if replay.Code != http.StatusCreated || !strings.Contains(replay.Body.String(), `"owner":"payments"`) {
		t.Fatalf("legacy replay = %d %s", replay.Code, replay.Body.String())
	}
	for _, tc := range []struct{ name, key, subject string }{
		{"unclaimed", "protocol-revoke:acme:new", "operator-a"},
		{"foreign-claim", key, "operator-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(tc.subject)
			r.Header.Set("Idempotency-Key", tc.key)
			out := httptest.NewRecorder()
			a.mutate(out, r, tc.key, func(context.Context, string) (int, any, error) {
				t.Fatal("reserved key reached the mutation")
				return 0, nil, nil
			})
			if out.Code != http.StatusBadRequest || !strings.Contains(out.Body.String(), "reserved internal format") {
				t.Fatalf("%s = %d %s", tc.name, out.Code, out.Body.String())
			}
		})
	}
}

func TestIssuanceRequestHTTPKeysAreLimitedToTheirWorkflowRoutes(t *testing.T) {
	const requestID = "22222222-2222-4222-8222-222222222222"
	const identityID = "33333333-3333-4333-8333-333333333333"
	for _, tc := range []struct {
		method, path, key string
		allowed           bool
	}{
		{http.MethodPost, "/api/v1/issuance-requests/" + requestID + "/prepare", "issuance-request-prepare:" + requestID, true},
		{http.MethodPost, "/api/v1/issuance-requests/" + requestID + "/complete", "issuance-request-complete:" + requestID, true},
		{http.MethodPost, "/api/v1/identities/" + identityID + "/transitions", "issuance-request-issue:" + requestID, true},
		{http.MethodPost, "/api/v1/issuance-requests/" + requestID + "/prepare", "issuance-request-prepare:44444444-4444-4444-8444-444444444444", false},
		{http.MethodPost, "/api/v1/issuance-requests/" + requestID + "/approve", "issuance-request-prepare:" + requestID, false},
		{http.MethodGet, "/api/v1/issuance-requests/" + requestID + "/prepare", "issuance-request-prepare:" + requestID, false},
		{http.MethodPost, "/api/v1/identities/" + identityID + "/transitions", "issue:transition:issuance-request-issue:" + requestID, false},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		if got := issuanceRequestHTTPKey(r, tc.key); got != tc.allowed {
			t.Errorf("%s %s with %q: allowed=%v, want %v", tc.method, tc.path, tc.key, got, tc.allowed)
		}
	}
}

func mutationBindingRequest(subject, method, path string) *http.Request {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	req := httptest.NewRequest(method, path, nil)
	principal := authz.Principal{TenantID: tenantID, Subject: subject}
	return req.WithContext(context.WithValue(req.Context(), principalCtxKey, principal))
}

func mutationBindingRequestWithBody(subject, method, path, body string) *http.Request {
	const tenantID = "11111111-1111-1111-1111-111111111111"
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	principal := authz.Principal{TenantID: tenantID, Subject: subject}
	return req.WithContext(context.WithValue(req.Context(), principalCtxKey, principal))
}

func TestMutateWorkloadReplayKeepsLegacySignedIDOmission(t *testing.T) {
	// Exercise the shared HTTP response recorder, not a signer mock. A saved
	// pre-field response must remain byte-identical after the response schema
	// grows; filling a missing ID from a new issuance would break AN-5.
	for _, path := range []string{"/api/v1/broker/agent-identities", "/api/v1/workloads/attested-issuance", "/api/v1/ephemeral"} {
		t.Run(path, func(t *testing.T) {
			a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
			request := func() *http.Request {
				return mutationBindingRequestWithBody("same-operator", http.MethodPost, path, `{"method":"k8s_sat"}`)
			}
			first := httptest.NewRecorder()
			a.mutate(first, request(), "retained-workload-result", func(context.Context, string) (int, any, error) {
				return http.StatusCreated, map[string]string{"subject": "friendly-subject", "certificate_pem": "retained-public-certificate"}, nil
			})
			if first.Code != http.StatusCreated || strings.Contains(first.Body.String(), "spiffe_id") {
				t.Fatal("legacy response fixture did not retain the optional-field omission")
			}
			replay := httptest.NewRecorder()
			a.mutate(replay, request(), "retained-workload-result", func(context.Context, string) (int, any, error) {
				t.Fatal("cached replay tried to issue or rebuild signed identity metadata")
				return 0, nil, nil
			})
			if replay.Code != first.Code || replay.Body.String() != first.Body.String() {
				t.Fatal("legacy workload response was rewritten on replay")
			}
		})
	}
}

func TestMutateFallbackBindingPreventsCrossRouteAndPrincipalReplay(t *testing.T) {
	for _, tc := range []struct {
		name    string
		durable bool
	}{
		{name: "transactional"},
		{name: "durable-fallback", durable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
			key := "shared-sensitive-key-" + tc.name
			calls := 0
			invoke := func(subject, method, path string, fn func(context.Context, string) (int, any, error)) *httptest.ResponseRecorder {
				t.Helper()
				recorder := httptest.NewRecorder()
				req := mutationBindingRequest(subject, method, path)
				if tc.durable {
					a.mutateDurable(recorder, req, key, fn)
				} else {
					a.mutate(recorder, req, key, fn)
				}
				return recorder
			}
			original := func(context.Context, string) (int, any, error) {
				calls++
				return http.StatusCreated, map[string]string{"credential": mutationBindingSecretSentinel}, nil
			}

			const escapedRoute = "/test/mutations/secret%2Fexport"
			first := invoke("issuer-a", http.MethodPost, escapedRoute, original)
			if first.Code != http.StatusCreated || !strings.Contains(first.Body.String(), mutationBindingSecretSentinel) {
				t.Fatalf("first response status=%d body=%s", first.Code, first.Body.String())
			}
			replayRan := false
			replay := invoke("issuer-a", http.MethodPost, escapedRoute, func(context.Context, string) (int, any, error) {
				replayRan = true
				return http.StatusCreated, map[string]string{"credential": "wrong"}, nil
			})
			if replay.Code != first.Code || replay.Body.String() != first.Body.String() || replayRan || calls != 1 {
				t.Fatalf("exact replay status=%d body=%s ran=%v calls=%d; first=%s", replay.Code, replay.Body.String(), replayRan, calls, first.Body.String())
			}

			for label, conflict := range map[string]*httptest.ResponseRecorder{
				"route": invoke("issuer-a", http.MethodPost, "/test/mutations/secret/export", func(context.Context, string) (int, any, error) {
					t.Fatal("cross-route collision reached callback")
					return 0, nil, nil
				}),
				"principal": invoke("issuer-b", http.MethodPost, escapedRoute, func(context.Context, string) (int, any, error) {
					t.Fatal("cross-principal collision reached callback")
					return 0, nil, nil
				}),
				"method": invoke("issuer-a", http.MethodPut, escapedRoute, func(context.Context, string) (int, any, error) {
					t.Fatal("cross-method collision reached callback")
					return 0, nil, nil
				}),
			} {
				if conflict.Code != http.StatusConflict {
					t.Fatalf("%s collision status=%d body=%s, want 409", label, conflict.Code, conflict.Body.String())
				}
				if strings.Contains(conflict.Body.String(), mutationBindingSecretSentinel) {
					t.Fatalf("%s conflict disclosed cached credential: %s", label, conflict.Body.String())
				}
			}
		})
	}
}

func TestMutateFallbackBindingRejectsChangedBodyAndQuery(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	const (
		key          = "same-route-changed-command"
		originalBody = `{"kind":"workload","name":"payments"}`
	)
	calls := 0
	firstRecorder := httptest.NewRecorder()
	firstRequest := mutationBindingRequestWithBody("operator-a", http.MethodPost, "/test/mutations/owners?mode=apply", originalBody)
	a.mutate(firstRecorder, firstRequest, key, func(_ context.Context, _ string) (int, any, error) {
		calls++
		raw, err := io.ReadAll(firstRequest.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != originalBody {
			t.Fatalf("handler body=%q, want restored %q", raw, originalBody)
		}
		return http.StatusCreated, map[string]string{"owner": "payments"}, nil
	})
	if firstRecorder.Code != http.StatusCreated {
		t.Fatalf("first status=%d body=%s", firstRecorder.Code, firstRecorder.Body.String())
	}

	invoke := func(path, body string, fn func(context.Context, string) (int, any, error)) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		req := mutationBindingRequestWithBody("operator-a", http.MethodPost, path, body)
		a.mutate(recorder, req, key, fn)
		return recorder
	}
	replay := invoke("/test/mutations/owners?mode=apply", originalBody, func(context.Context, string) (int, any, error) {
		t.Fatal("exact replay reached callback")
		return 0, nil, nil
	})
	if replay.Code != firstRecorder.Code || replay.Body.String() != firstRecorder.Body.String() || calls != 1 {
		t.Fatalf("exact replay=%d/%s calls=%d; first=%d/%s", replay.Code, replay.Body.String(), calls, firstRecorder.Code, firstRecorder.Body.String())
	}

	for label, conflict := range map[string]*httptest.ResponseRecorder{
		"body": invoke("/test/mutations/owners?mode=apply", `{"kind":"workload","name":"other"}`, func(context.Context, string) (int, any, error) {
			t.Fatal("changed body reached callback")
			return 0, nil, nil
		}),
		"query": invoke("/test/mutations/owners?mode=preview", originalBody, func(context.Context, string) (int, any, error) {
			t.Fatal("changed query reached callback")
			return 0, nil, nil
		}),
	} {
		if conflict.Code != http.StatusConflict || calls != 1 {
			t.Fatalf("%s conflict=%d/%s calls=%d, want 409 without callback", label, conflict.Code, conflict.Body.String(), calls)
		}
	}
}

func TestMutateFallbackBindingRejectsOversizeBeforeClaim(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	const key = "oversize-must-not-claim"
	oversize := mutationBindingRequestWithBody("operator-a", http.MethodPost, "/test/mutations/owners", strings.Repeat("x", defaultRESTJSONBodyLimit+1))
	recorder := httptest.NewRecorder()
	called := false
	a.mutate(recorder, oversize, key, func(context.Context, string) (int, any, error) {
		called = true
		return http.StatusCreated, nil, nil
	})
	if recorder.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("oversize request=%d/%s callback=%v, want 413 before claim", recorder.Code, recorder.Body.String(), called)
	}

	valid := mutationBindingRequestWithBody("operator-a", http.MethodPost, "/test/mutations/owners", `{"kind":"workload","name":"payments"}`)
	retry := httptest.NewRecorder()
	a.mutate(retry, valid, key, func(context.Context, string) (int, any, error) {
		called = true
		return http.StatusCreated, map[string]string{"owner": "payments"}, nil
	})
	if retry.Code != http.StatusCreated || !called {
		t.Fatalf("valid retry after oversize=%d/%s callback=%v, want unclaimed 201", retry.Code, retry.Body.String(), called)
	}
}

func TestMutateBoundCachesProblemResponseMediaTypeAndBinding(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	const (
		key     = "stable-unavailable"
		binding = "sha256:stable-unavailable-command"
		detail  = "provider execution is unavailable before effects"
	)
	calls := 0
	invoke := func(commandBinding string, fn func(context.Context, string) (int, any, error)) *httptest.ResponseRecorder {
		t.Helper()
		recorder := httptest.NewRecorder()
		req := mutationBindingRequest("operator-a", http.MethodPost, "/test/mutations/unavailable")
		a.mutateWithRecorder(recorder, req, key, commandBinding, fn, false)
		return recorder
	}
	first := invoke(binding, func(context.Context, string) (int, any, error) {
		calls++
		return http.StatusServiceUnavailable,
			problem.New(http.StatusServiceUnavailable, detail), nil
	})
	if first.Code != http.StatusServiceUnavailable ||
		first.Header().Get("Content-Type") != problem.MediaType ||
		!strings.Contains(first.Body.String(), detail) {
		t.Fatalf("first cached problem = %d %q %s", first.Code,
			first.Header().Get("Content-Type"), first.Body.String())
	}
	replay := invoke(binding, func(context.Context, string) (int, any, error) {
		t.Fatal("exact problem replay reached callback")
		return 0, nil, nil
	})
	if replay.Code != first.Code || replay.Body.String() != first.Body.String() ||
		replay.Header().Get("Content-Type") != problem.MediaType || calls != 1 {
		t.Fatalf("problem replay = %d %q %s calls=%d; first=%d %q %s",
			replay.Code, replay.Header().Get("Content-Type"), replay.Body.String(), calls,
			first.Code, first.Header().Get("Content-Type"), first.Body.String())
	}
	conflict := invoke("sha256:changed-command", func(context.Context, string) (int, any, error) {
		t.Fatal("changed binding reached cached problem callback")
		return 0, nil, nil
	})
	if conflict.Code != http.StatusConflict || calls != 1 {
		t.Fatalf("changed binding = %d %s calls=%d, want 409 without callback",
			conflict.Code, conflict.Body.String(), calls)
	}
}

func TestMutateFallbackBindingRequiresAuthenticatedPrincipal(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	req := httptest.NewRequest(http.MethodPost, "/test/mutations/direct", nil)
	req.Header.Set("X-Tenant-ID", "11111111-1111-1111-1111-111111111111")
	recorder := httptest.NewRecorder()
	called := false
	a.mutate(recorder, req, "direct-unauthenticated", func(context.Context, string) (int, any, error) {
		called = true
		return http.StatusCreated, nil, nil
	})
	if recorder.Code != http.StatusUnauthorized || called {
		t.Fatalf("direct unauthenticated mutation status=%d called=%v body=%s, want credential-free 401", recorder.Code, called, recorder.Body.String())
	}
}

func TestMutateFallbackBindingRejectsLegacyUnboundCredentialCache(t *testing.T) {
	const key = "legacy-unbound-sensitive-cache"
	idem := orchestrator.NewMemoryIdempotency()
	if _, err := idem.Do(context.Background(), "11111111-1111-1111-1111-111111111111", key, func(context.Context) ([]byte, error) {
		return []byte(`{"s":201,"b":{"credential":"` + mutationBindingSecretSentinel + `"}}`), nil
	}); err != nil {
		t.Fatal(err)
	}
	a := New(nil, idem, nil)
	recorder := httptest.NewRecorder()
	called := false
	a.mutate(recorder, mutationBindingRequest("issuer-b", http.MethodPost, "/test/mutations/legacy-collision"), key, func(context.Context, string) (int, any, error) {
		called = true
		return http.StatusCreated, nil, nil
	})
	if recorder.Code != http.StatusConflict || called {
		t.Fatalf("legacy cache collision status=%d called=%v body=%s, want 409 before callback", recorder.Code, called, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), mutationBindingSecretSentinel) {
		t.Fatalf("legacy cache conflict disclosed cached credential: %s", recorder.Body.String())
	}
}

func TestMutateFallbackBindingMemorySingleFlight(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	const (
		key  = "memory-bound-concurrent"
		path = "/test/mutations/concurrent"
	)
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		recorder := httptest.NewRecorder()
		a.mutate(recorder, mutationBindingRequest("issuer-a", http.MethodPost, path), key, func(context.Context, string) (int, any, error) {
			calls.Add(1)
			close(entered)
			<-release
			return http.StatusCreated, map[string]string{"credential": mutationBindingSecretSentinel}, nil
		})
		firstDone <- recorder
	}()
	<-entered

	secondStarted := make(chan struct{})
	secondCallback := make(chan struct{}, 1)
	secondDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		close(secondStarted)
		recorder := httptest.NewRecorder()
		a.mutate(recorder, mutationBindingRequest("issuer-a", http.MethodPost, path), key, func(context.Context, string) (int, any, error) {
			calls.Add(1)
			secondCallback <- struct{}{}
			return http.StatusCreated, map[string]string{"credential": "wrong-second-effect"}, nil
		})
		secondDone <- recorder
	}()
	<-secondStarted
	secondRanWhileFirstActive := false
	select {
	case <-secondCallback:
		secondRanWhileFirstActive = true
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	first, second := <-firstDone, <-secondDone
	if secondRanWhileFirstActive || calls.Load() != 1 {
		t.Fatalf("concurrent callbacks ran=%d second-active=%v, want one callback", calls.Load(), secondRanWhileFirstActive)
	}
	if first.Code != http.StatusCreated || second.Code != http.StatusCreated || first.Body.String() != second.Body.String() {
		t.Fatalf("single-flight responses first=%d/%s second=%d/%s", first.Code, first.Body.String(), second.Code, second.Body.String())
	}
}

func TestMemoryBoundDifferentBindingWaitsWithoutDeadlock(t *testing.T) {
	idem := orchestrator.NewMemoryIdempotency()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	entered := make(chan struct{})
	release := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		_, err := idem.DoBound(ctx, "tenant-a", "shared", "binding-a", func(context.Context) ([]byte, error) {
			close(entered)
			<-release
			return []byte("binding-a-result"), nil
		})
		firstDone <- err
	}()
	<-entered

	secondStarted := make(chan struct{})
	secondDone := make(chan error, 1)
	secondCalled := atomic.Bool{}
	go func() {
		close(secondStarted)
		_, err := idem.DoBound(ctx, "tenant-a", "shared", "binding-b", func(context.Context) ([]byte, error) {
			secondCalled.Store(true)
			return []byte("must-not-run"), nil
		})
		secondDone <- err
	}()
	<-secondStarted
	select {
	case err := <-secondDone:
		close(release)
		t.Fatalf("different binding returned before transactional owner committed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-firstDone:
		if err != nil {
			t.Fatalf("first binding: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("first binding deadlocked")
	}
	select {
	case err := <-secondDone:
		if !errors.Is(err, orchestrator.ErrIdempotencyConflict) || secondCalled.Load() {
			t.Fatalf("different binding err=%v callback=%v, want conflict without callback", err, secondCalled.Load())
		}
	case <-ctx.Done():
		t.Fatal("different binding deadlocked after owner commit")
	}
}

func TestMemoryBoundCredentialCacheIsOpaqueToLegacyReaders(t *testing.T) {
	idem := orchestrator.NewMemoryIdempotency()
	const sentinel = "memory-bound-secret-must-not-open"
	tests := []struct {
		name string
		call func(context.Context, string, func(context.Context) ([]byte, error)) ([]byte, error)
	}{
		{name: "Do", call: func(ctx context.Context, key string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
			return idem.Do(ctx, "tenant-a", key, fn)
		}},
		{name: "DoDurableEffect", call: func(ctx context.Context, key string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
			return idem.DoDurableEffect(ctx, "tenant-a", key, fn)
		}},
		{name: "DoAtMostOnceEffect", call: func(ctx context.Context, key string, fn func(context.Context) ([]byte, error)) ([]byte, error) {
			return idem.DoAtMostOnceEffect(ctx, "tenant-a", key, fn)
		}},
		{name: "Result", call: func(ctx context.Context, key string, _ func(context.Context) ([]byte, error)) ([]byte, error) {
			return idem.Result(ctx, "tenant-a", key)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key := "bound-to-legacy-" + test.name
			if _, err := idem.DoBound(context.Background(), "tenant-a", key, "authenticated-command", func(context.Context) ([]byte, error) {
				return []byte(sentinel), nil
			}); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			called := atomic.Bool{}
			type outcome struct {
				result []byte
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				result, err := test.call(ctx, key, func(context.Context) ([]byte, error) {
					called.Store(true)
					return []byte("legacy-effect-must-not-run"), nil
				})
				done <- outcome{result: result, err: err}
			}()
			select {
			case got := <-done:
				if !errors.Is(got.err, orchestrator.ErrIdempotencyConflict) || called.Load() || len(got.result) != 0 {
					t.Fatalf("bound->legacy result=%q err=%v callback=%v, want empty conflict", got.result, got.err, called.Load())
				}
				if strings.Contains(string(got.result), sentinel) || strings.Contains(got.err.Error(), sentinel) {
					t.Fatalf("bound->legacy conflict disclosed credential result=%q err=%v", got.result, got.err)
				}
			case <-ctx.Done():
				t.Fatalf("bound->legacy %s deadlocked", test.name)
			}
		})
	}
}

// A caller whose input was refused corrects it and sends it with the same key. A server that
// failed in the middle keeps the key for the same request.
func TestRefusedInputLeavesTheKeyOfADurableMutationFree(t *testing.T) {
	a := New(nil, orchestrator.NewMemoryIdempotency(), nil)
	send := func(key, body string, answer func() (int, any, error)) *httptest.ResponseRecorder {
		r := mutationBindingRequestWithBody("operator-a", http.MethodPost, "/test/mutations/owners", body)
		r.Header.Set("Idempotency-Key", key)
		out := httptest.NewRecorder()
		a.mutateDurable(out, r, key, func(context.Context, string) (int, any, error) { return answer() })
		return out
	}
	created := func() (int, any, error) { return http.StatusCreated, map[string]string{"owner": "payments"}, nil }
	for status, wantRetry := range map[int]int{
		http.StatusBadRequest: http.StatusCreated, http.StatusUnprocessableEntity: http.StatusCreated,
		http.StatusBadGateway: http.StatusConflict,
	} {
		key := "corrected-" + strconv.Itoa(status)
		refused := send(key, `{"nmae":"payments"}`, func() (int, any, error) { return 0, nil, errStatus(status, "name is required") })
		if refused.Code != status || !strings.Contains(refused.Body.String(), "name is required") {
			t.Fatalf("first answer = %d %s, want %d with its reason", refused.Code, refused.Body.String(), status)
		}
		if out := send(key, `{"name":"payments"}`, created); out.Code != wantRetry {
			t.Errorf("after %d the corrected request with the same key = %d %s, want %d", status, out.Code, out.Body.String(), wantRetry)
		}
	}
}
