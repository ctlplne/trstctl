// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A request that nobody approves used to wait without a word: no event, no condition. After the
// grace the controller says on the request and on its Certificate what is missing and where to
// read the steps; before it, it only says when to look again.
func TestUnapprovedRequestGetsEventsAfterTheGrace(t *testing.T) {
	api := newFakeAPI(resEvents, resRequests, resClusterIssuers)
	kube := httptest.NewServer(api.handler())
	t.Cleanup(kube.Close)
	controller, err := NewIssuerController(New(kube.URL, "tok", "apps", kube.Client()), nil, DefaultIssuerGroup, "https://trstctl.test/api/v1/ca/authorities/a1/issue")
	if err != nil {
		t.Fatal(err)
	}
	ref := map[string]any{"name": "platform", "kind": "ClusterIssuer", "group": DefaultIssuerGroup}
	request := func(name string, age time.Duration) map[string]any {
		return map[string]any{
			"metadata": map[string]any{
				"name": name, "namespace": "apps", "uid": "uid-" + name,
				"creationTimestamp": time.Now().Add(-age).UTC().Format(time.RFC3339),
				"ownerReferences": []any{map[string]any{
					"apiVersion": "cert-manager.io/v1", "kind": "Certificate", "name": "web", "uid": "cert-uid", "controller": true,
				}},
			},
			"spec": map[string]any{"issuerRef": ref},
		}
	}
	issuers := map[string]issuerConfig{"platform": {}}

	_, young, err := controller.syncCertificateRequest(context.Background(), request("web-1", 5*time.Second), nil, issuers)
	if err != nil {
		t.Fatal(err)
	}
	if young.State != "pending" || young.Reason != "approval_pending" || young.recheck <= 0 || young.recheck > approvalGrace {
		t.Fatalf("a young request is %+v", young)
	}
	if events := api.listObjects(resEvents); len(events) != 0 {
		t.Fatalf("an event after 5 seconds: %v", events)
	}

	for range 2 {
		_, old, err := controller.syncCertificateRequest(context.Background(), request("web-2", 3*time.Minute), nil, issuers)
		if err != nil {
			t.Fatal(err)
		}
		if old.State != "pending" || old.Reason != "approval_pending" || old.recheck != 0 {
			t.Fatalf("an old request is %+v", old)
		}
	}
	events := api.listObjects(resEvents)
	if len(events) != 2 {
		t.Fatalf("%d events after two passes, want one for the request and one for its Certificate: %v", len(events), events)
	}
	kinds := map[string]bool{}
	for _, event := range events {
		involved, _ := event["involvedObject"].(map[string]any)
		kinds[involved["kind"].(string)] = true
		message, _ := event["message"].(string)
		if event["type"] != "Warning" || event["reason"] != "ApprovalMissing" ||
			!strings.Contains(message, "No approver has approved") || !strings.Contains(message, "kubernetes-cert-manager-approval") {
			t.Fatalf("event = %v", event)
		}
	}
	if !kinds["CertificateRequest"] || !kinds["Certificate"] {
		t.Fatalf("events are about %v", kinds)
	}
}
