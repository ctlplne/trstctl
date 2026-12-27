// SPDX-License-Identifier: BUSL-1.1
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/acm"
	"trstctl.com/trstctl/internal/connector/acm/acmtest"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// cloudOutage stands in front of the ACM double as a proxy that takes a right away, or that
// lets an import arrive and loses the answer.
type cloudOutage struct {
	next http.RoundTripper
	mode atomic.Int32 // 0 open, 1 refused, 2 answer lost
}

func (c *cloudOutage) RoundTrip(req *http.Request) (*http.Response, error) {
	write := strings.HasSuffix(req.Header.Get("X-Amz-Target"), ".ImportCertificate")
	switch {
	case c.mode.Load() == 1 && write:
		_ = req.Body.Close()
		return &http.Response{StatusCode: http.StatusBadRequest, Request: req, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
			`{"__type":"AccessDeniedException","message":"User is not authorized to perform: acm:ImportCertificate"}`))}, nil
	case c.mode.Load() == 2 && write:
		resp, err := c.next.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		return nil, errors.New("connection reset by peer")
	}
	return c.next.RoundTrip(req)
}

// A delivery the server makes itself stays owed through an outage: it is tried again, says
// why it waits, never counts as succeeded, does not stop renewal and arrives when the target
// takes it again.
func TestServedServerDeliveryComesBackAfterAnOutage(t *testing.T) {
	const (
		accessKey = "AKIDOUTAGE"
		secretKey = "OutageSecretKeyForSigV4Only" // #nosec G101 -- fabricated fixture credential; no value is real (CWE-798)
		arn       = "arn:aws:acm:us-east-1:123456789012:certificate/outage"
		hostname  = "orders.outage.test"
	)
	cloud := acmtest.New(accessKey, secretKey)
	defer cloud.Close()
	outage := &cloudOutage{next: cloud.Client().Transport}
	registry := connector.NewRegistry()
	if err := registry.RegisterFactoryWithReplaySafety("aws-acm", func(_ context.Context, _ connector.DeployPayload) (connector.Connector, connector.Ops, func(), error) {
		c := acm.New("us-east-1", acm.Credentials{AccessKeyID: accessKey, SecretAccessKey: []byte(secretKey)}, acm.WithEndpoint(cloud.URL()))
		return c, connector.NewHTTPOps(&http.Client{Transport: outage}), c.Close, nil
	}, nativeConnectorReplaySafety("aws-acm")); err != nil {
		t.Fatal(err)
	}
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.ConnectorRegistry = registry
		d.LifecycleRenewBefore = 24 * time.Hour
	})
	ctx := t.Context()
	tok := seedScopedToken(t, h.store, h.tenant, "owners:read", "owners:write", "identities:read", "identities:write",
		"issuers:read", "profiles:read", "certs:read", "certs:write", "certs:issue", "connectors:read", "connectors:write", "lifecycle:read", "secrets:read", "notifications:read")
	post := func(path, key string, body any) map[string]any {
		t.Helper()
		status, raw := secretsReqKey(t, h, http.MethodPost, path, tok, key, body)
		if status/100 != 2 {
			t.Fatalf("POST %s: %d %s", path, status, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	get := func(path string) []byte {
		t.Helper()
		status, raw := secretsReq(t, h, http.MethodGet, path, tok, nil)
		if status != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, status, raw)
		}
		return raw
	}
	drain := func() {
		t.Helper()
		if err := h.srv.Drain(ctx); err != nil {
			t.Fatal(err)
		}
	}
	owner := post("/api/v1/owners", "outage-owner", map[string]any{"kind": "workload", "name": "orders"})
	target := post("/api/v1/connectors/targets", "outage-target", map[string]any{"name": arn, "connector": "aws-acm", "enabled": true,
		"config": map[string]any{"region": "us-east-1", "access_key_id": accessKey, "secret_access_key_ref": "secret://connectors/aws-acm/outage"}})
	targetID := target["id"].(string)
	request := map[string]any{"owner_id": owner["id"], "identity_name": hostname, "target_id": targetID,
		"issuer": map[string]any{"source": "platform", "id": "trstctl-issuing-ca"}, "reason": "outage journey"}
	preview := post("/api/v1/lifecycle/endpoint-bindings/preview", "", request)
	request["preview_fingerprint"] = preview["request_fingerprint"]
	identityID := post("/api/v1/lifecycle/endpoint-bindings", "outage-bind", request)["identity"].(map[string]any)["id"].(string)
	drain()

	receipt := func() store.ConnectorDeliveryReceipt {
		t.Helper()
		var fingerprint string
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT fingerprint FROM connector_delivery_receipts WHERE tenant_id=$1 AND identity_id=$2
				AND destination='connector.deploy' ORDER BY latest_event_sequence DESC LIMIT 1`, h.tenant, identityID).Scan(&fingerprint)
		}); err != nil {
			t.Fatal(err)
		}
		r, found, err := h.store.IdentityNewestDelivery(ctx, h.tenant, identityID, fingerprint)
		if err != nil || !found {
			t.Fatalf("no delivery receipt: %v", err)
		}
		return r
	}
	inCloud := func() string {
		t.Helper()
		got, ok := cloud.Imported(arn)
		if !ok {
			t.Fatal("ACM holds no certificate")
		}
		return connector.CertificateFingerprint(got.Certificate)
	}
	first := receipt()
	if first.Status != "delivered" || inCloud() != first.Fingerprint {
		t.Fatalf("first delivery: %+v", first)
	}
	renewAt := func(fingerprint string) {
		t.Helper()
		cert, err := h.store.GetCertificateByFingerprint(ctx, h.tenant, fingerprint)
		if err != nil || cert.NotAfter == nil {
			t.Fatalf("certificate: %v", err)
		}
		if n, err := h.srv.runLifecycleOnceAt(ctx, cert.NotAfter.Add(-12*time.Hour)); err != nil || n != 1 {
			t.Fatalf("renewal: queued=%d err=%v", n, err)
		}
		drain()
	}
	wake := func() {
		t.Helper()
		if err := h.store.WakeTargetDeliveries(ctx, h.tenant, targetID); err != nil {
			t.Fatal(err)
		}
		drain()
	}
	job := func(r store.ConnectorDeliveryReceipt) (status string, attempts int) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT status, attempts FROM outbox WHERE tenant_id=$1 AND id=$2`, h.tenant, *r.OutboxID).Scan(&status, &attempts)
		}); err != nil {
			t.Fatal(err)
		}
		return status, attempts
	}
	runStatus := func(successor string) string {
		t.Helper()
		var page struct {
			Items []struct {
				Status      string `json:"status"`
				Successor   string `json:"successor_fingerprint"`
				FailureText string `json:"error"`
			} `json:"items"`
		}
		if err := json.Unmarshal(get("/api/v1/lifecycle/rotation-runs?identity_id="+identityID), &page); err != nil {
			t.Fatal(err)
		}
		for _, run := range page.Items {
			if run.Successor == successor {
				return run.Status
			}
		}
		t.Fatalf("no renewal run for %s: %+v", successor, page.Items)
		return ""
	}

	outage.mode.Store(1)
	renewAt(first.Fingerprint)
	waiting := receipt()
	if waiting.Fingerprint == first.Fingerprint || waiting.Status != "failed" || waiting.Reason != store.DeliveryReasonRefused ||
		!strings.Contains(waiting.Detail, "AccessDeniedException") || !strings.Contains(waiting.Detail, "acm:ImportCertificate") {
		t.Fatalf("refused delivery: %+v", waiting)
	}
	// Past the ordinary budget of ten attempts it is still queued.
	for range 14 {
		wake()
	}
	if status, attempts := job(waiting); status != "pending" || attempts < 12 {
		t.Fatalf("the delivery was given up: %s after %d attempts", status, attempts)
	}
	if got := runStatus(waiting.Fingerprint); got != "waiting" {
		t.Fatalf("renewal run reads %q while its certificate waits", got)
	}
	item, err := h.srv.LifecycleAutomationItem(ctx, h.tenant, identityID, time.Now())
	if err != nil || item == nil || item.RenewalSource != "delivery_waiting" || !strings.Contains(strings.Join(item.Blockers, " "), "Retry delivery") {
		t.Fatalf("plan: %+v %v", item, err)
	}
	if view := get("/api/v1/identities/" + identityID + "/application"); !bytes.Contains(view, []byte(`"delivery_waiting"`)) || bytes.Contains(view, []byte("nothing to recover: renewal has not failed")) {
		t.Fatalf("application view: %s", view)
	}
	// Fifteen attempts are one message, with the store's own words and what happens next.
	var notices int
	var said string
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*), coalesce(max(convert_from(payload, 'UTF8')::jsonb ->> 'detail'), '') FROM outbox
			WHERE tenant_id=$1 AND destination=$2 AND convert_from(payload, 'UTF8')::jsonb ->> 'identity_id' = $3`, h.tenant,
			notify.DestinationRenewalFailure, identityID).Scan(&notices, &said)
	}); err != nil || notices != 1 || !strings.Contains(said, "AccessDeniedException") || !strings.Contains(said, "tries again by itself") {
		t.Fatalf("alerts=%d %q %v", notices, said, err)
	}
	// Renewal goes on by itself, and only when the waiting certificate is due.
	if n, err := h.srv.RunLifecycleOnce(ctx); err != nil || n != 0 {
		t.Fatalf("a certificate that is not due was renewed: %d %v", n, err)
	}
	renewAt(waiting.Fingerprint)
	successor := receipt()
	if successor.Fingerprint == waiting.Fingerprint || successor.Status != "failed" {
		t.Fatalf("renewal during the outage: %+v", successor)
	}
	wake()
	if status, _ := job(waiting); status != "delivered" {
		t.Fatalf("the replaced certificate is still queued: %s", status)
	}
	if inCloud() != first.Fingerprint {
		t.Fatal("ACM changed while the right was missing")
	}

	// The answer is lost after the import arrived, then the right comes back.
	outage.mode.Store(2)
	wake()
	if lost := receipt(); lost.Status != "failed" || lost.Reason != store.DeliveryReasonUncertain {
		t.Fatalf("lost answer: %+v", lost)
	}
	outage.mode.Store(0)
	retry := receipt()
	var shown struct {
		Retry *store.HostDeliveryRetry `json:"retry"`
	}
	if err := json.Unmarshal(get("/api/v1/connectors/deliveries/"+retry.ID), &shown); err != nil || shown.Retry == nil {
		t.Fatalf("no retry offered: %v", err)
	}
	post("/api/v1/connectors/deliveries/"+retry.ID+"/retry", "outage-retry", shown.Retry)
	drain()
	done := receipt()
	if done.Status != "delivered" || done.Fingerprint != successor.Fingerprint || inCloud() != successor.Fingerprint {
		t.Fatalf("after the outage: %+v", done)
	}
	if got := runStatus(successor.Fingerprint); got != "succeeded" {
		t.Fatalf("renewal run reads %q after delivery", got)
	}
}
