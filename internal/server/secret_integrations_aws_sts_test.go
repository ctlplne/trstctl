// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

type onceAWSSTSProvider struct {
	calls int
	fail  bool
	raw   []byte
}

func (p *onceAWSSTSProvider) Name() string                             { return "aws-sts" }
func (p *onceAWSSTSProvider) DynamicSecretNeedsAtMostOnceEffect() bool { return true }
func (p *onceAWSSTSProvider) Generate(_ context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	p.calls++
	if p.fail {
		return dynsecret.Credential{}, errors.New("AWS response was lost after AssumeRole")
	}
	p.raw = []byte("session-secret")
	return dynsecret.Credential{BackendRef: req.LeaseID, Secret: p.raw}, nil
}
func (p *onceAWSSTSProvider) Revoke(context.Context, string) error { return nil }

func TestAWSSTSOutboxUsesAtMostOnceEffectAndReplaysProtectedResult(t *testing.T) {
	ctx := context.Background()
	provider := &onceAWSSTSProvider{}
	d := &secretIntegrationOutboxDispatcher{idem: orchestrator.NewMemoryIdempotency()}
	m := orchestrator.Message{TenantID: "11111111-1111-1111-1111-111111111111"}
	command := projections.DynamicSecretIssueCommand{ID: "22222222-2222-2222-2222-222222222222"}
	req := dynsecret.GenerateRequest{Role: "reader", LeaseID: command.ID, TTL: 20 * time.Minute}
	first, err := d.generateDynamicSecretCredential(ctx, m, command, store.DynamicSecretLease{}, provider, req)
	if err != nil {
		t.Fatal(err)
	}
	second, err := d.generateDynamicSecretCredential(ctx, m, command, store.DynamicSecretLease{}, provider, req)
	if err != nil {
		t.Fatal(err)
	}
	if provider.calls != 1 || !bytes.Equal(first.Secret, second.Secret) || first.BackendRef != second.BackendRef {
		t.Fatalf("AWS STS replay minted a second session: calls=%d", provider.calls)
	}
	if !bytes.Equal(provider.raw, make([]byte, len(provider.raw))) {
		t.Fatal("temporary STS credential bytes were not wiped after recording")
	}
}

func TestAWSSTSOutboxNeverRetriesAmbiguousAssumeRole(t *testing.T) {
	ctx := context.Background()
	provider := &onceAWSSTSProvider{fail: true}
	d := &secretIntegrationOutboxDispatcher{idem: orchestrator.NewMemoryIdempotency()}
	m := orchestrator.Message{TenantID: "11111111-1111-1111-1111-111111111111"}
	command := projections.DynamicSecretIssueCommand{ID: "33333333-3333-3333-3333-333333333333"}
	req := dynsecret.GenerateRequest{Role: "reader", LeaseID: command.ID, TTL: 20 * time.Minute}
	for range 2 {
		_, err := d.generateDynamicSecretCredential(ctx, m, command, store.DynamicSecretLease{}, provider, req)
		if !errors.Is(err, orchestrator.ErrEffectIndeterminate) {
			t.Fatalf("ambiguous AssumeRole result = %v, want indeterminate", err)
		}
	}
	if provider.calls != 1 {
		t.Fatalf("ambiguous AWS STS operation was submitted %d times", provider.calls)
	}
}

// A provider that could not be reached got no request, so the lease's next
// attempt asks again; only an attempt that may have minted stays fenced.
func TestAtMostOnceLeaseRetriesAfterAnUnreachableProvider(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	provider := &httpOnceProvider{client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if down.Load() {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}}}
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { provider.minted.Add(1) }))
	t.Cleanup(server.Close)
	provider.url = server.URL
	d := &secretIntegrationOutboxDispatcher{idem: orchestrator.NewMemoryIdempotency()}
	m := orchestrator.Message{TenantID: "11111111-1111-1111-1111-111111111111"}
	command := projections.DynamicSecretIssueCommand{ID: "44444444-4444-4444-4444-444444444444"}
	req := dynsecret.GenerateRequest{Role: "reader", LeaseID: command.ID, TTL: 20 * time.Minute}
	if _, err := d.generateDynamicSecretCredential(t.Context(), m, command, store.DynamicSecretLease{}, provider, req); err == nil || errors.Is(err, orchestrator.ErrEffectIndeterminate) {
		t.Fatalf("an unreachable provider = %v, want a failure that is not uncertain", err)
	}
	down.Store(false)
	for range 2 {
		if _, err := d.generateDynamicSecretCredential(t.Context(), m, command, store.DynamicSecretLease{}, provider, req); err != nil {
			t.Fatalf("the same lease after the provider came back: %v", err)
		}
	}
	if got := provider.minted.Load(); got != 1 {
		t.Fatalf("the provider minted %d credentials for one lease, want 1", got)
	}
}

type httpOnceProvider struct {
	onceAWSSTSProvider
	client *http.Client
	url    string
	minted atomic.Int32
}

func (p *httpOnceProvider) Generate(ctx context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	order, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, http.NoBody) // #nosec G704 -- the test's own loopback server (CWE-918)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	resp, err := p.client.Do(order) // #nosec G704 -- the test's own loopback server (CWE-918)
	if err != nil {
		return dynsecret.Credential{}, err
	}
	_ = resp.Body.Close()
	return p.onceAWSSTSProvider.Generate(ctx, req)
}

func TestAWSSTSIndeterminateTerminalReceiptNamesCloudTrailReconciliation(t *testing.T) {
	provider := &onceAWSSTSProvider{}
	d := &secretIntegrationOutboxDispatcher{fallbackDynamicProviders: []dynsecret.Provider{provider}}
	tenantID := "11111111-1111-1111-1111-111111111111"
	got := d.dynamicSecretTerminalIssueFailure(tenantID, provider.Name(), orchestrator.ErrEffectIndeterminate)
	if !strings.Contains(got, "AssumeRole outcome is indeterminate") || !strings.Contains(got, "CloudTrail") {
		t.Fatalf("ambiguous AWS STS terminal receipt hid reconciliation: %q", got)
	}
	if got := d.dynamicSecretTerminalIssueFailure(tenantID, provider.Name(), errors.New("temporary outage")); strings.Contains(got, "CloudTrail") {
		t.Fatalf("definite pre-call outage was mislabeled as an AWS session: %q", got)
	}
}
