// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// eventSource names the controller in the events it emits.
const eventSource = "trstctl-issuer-controller"

// recordEvent creates one Kubernetes event for obj, which kubectl describe shows. It is a
// courtesy to the reader: when the controller may not create events, or the API server
// refuses, the Ready condition still holds the same words, so the failure is not an error.
func (c *IssuerController) recordEvent(ctx context.Context, namespace string, obj map[string]any, eventType, reason, message string) {
	now := time.Now().UTC().Format(time.RFC3339)
	event := map[string]any{
		"apiVersion": "v1", "kind": "Event",
		"metadata": map[string]any{"generateName": objectName(obj) + ".", "namespace": namespace},
		"involvedObject": map[string]any{
			"apiVersion": trstctlAPIVersion, "kind": "Certificate",
			"namespace": namespace, "name": objectName(obj), "uid": objectUID(obj),
		},
		"type": eventType, "reason": reason, "message": message,
		"source":         map[string]any{"component": eventSource},
		"firstTimestamp": now, "lastTimestamp": now, "count": 1,
	}
	st, _, err := c.client.request(ctx, http.MethodPost, "/api/v1/namespaces/"+namespace+"/events", event)
	if (err != nil || st/100 != 2) && c.logf != nil {
		c.logf("trstctl Certificate %s/%s: could not create an event for %s (status %d)", namespace, objectName(obj), reason, st)
	}
}

// approvalGrace is how long a CertificateRequest may wait for cert-manager's approval before the
// controller says that nobody gave it. An approver answers within seconds.
var approvalGrace = 60 * time.Second

// approvalMissingMessage tells the owner of a request what is missing and where to read how to add it.
const approvalMissingMessage = "No approver has approved this request, so trstctl does not sign it. cert-manager does not approve requests " +
	"for an external issuer by itself: install an approver and bind a policy to the requester. " +
	"https://docs.trstctl.com/runbooks/kubernetes-cert-manager-approval/ has the steps."

// noteMissingApproval writes a Warning event on a request that still lacks its approval after
// approvalGrace, and on the cert-manager Certificate that owns it, so kubectl describe shows what is
// missing. It returns how long to wait before the request is old enough, or zero. An event keeps a
// fixed name, so a pass that finds it already there writes nothing, and one that finds it expired
// writes it again.
func (c *IssuerController) noteMissingApproval(ctx context.Context, namespace string, cr map[string]any, now time.Time) time.Duration {
	created, err := time.Parse(time.RFC3339, objectCreated(cr))
	if err != nil {
		return 0
	}
	if wait := approvalGrace - now.Sub(created); wait > 0 {
		return wait
	}
	c.recordNamedEvent(ctx, namespace, objectName(cr)+".approval-missing", involvedObject{
		apiVersion: "cert-manager.io/v1", kind: "CertificateRequest", name: objectName(cr), uid: objectUID(cr),
	}, "Warning", "ApprovalMissing", approvalMissingMessage)
	if owner := controllerOwner(cr, "cert-manager.io/v1", "Certificate"); owner.name != "" {
		owner.apiVersion, owner.kind = "cert-manager.io/v1", "Certificate"
		c.recordNamedEvent(ctx, namespace, owner.name+".approval-missing", owner, "Warning", "ApprovalMissing",
			"Its request "+objectName(cr)+" has no approval. "+approvalMissingMessage)
	}
	return 0
}

// involvedObject names the object an event is about.
type involvedObject struct{ apiVersion, kind, name, uid string }

// controllerOwner is the owner that controls obj with the given API version and kind.
func controllerOwner(obj map[string]any, apiVersion, kind string) involvedObject {
	meta, _ := obj["metadata"].(map[string]any)
	owners, _ := meta["ownerReferences"].([]any)
	for _, entry := range owners {
		owner, _ := entry.(map[string]any)
		if owner["apiVersion"] == apiVersion && owner["kind"] == kind && owner["controller"] == true {
			return involvedObject{name: stringField(owner, "name"), uid: stringField(owner, "uid")}
		}
	}
	return involvedObject{}
}

// recordNamedEvent is recordEvent for an object of any kind, under a name that makes a repeat
// a conflict (409), which counts as written.
func (c *IssuerController) recordNamedEvent(ctx context.Context, namespace, name string, about involvedObject, eventType, reason, message string) {
	now := time.Now().UTC().Format(time.RFC3339)
	event := map[string]any{
		"apiVersion": "v1", "kind": "Event",
		"metadata": map[string]any{"name": name, "namespace": namespace},
		"involvedObject": map[string]any{
			"apiVersion": about.apiVersion, "kind": about.kind, "namespace": namespace, "name": about.name, "uid": about.uid,
		},
		"type": eventType, "reason": reason, "message": message,
		"source":         map[string]any{"component": eventSource},
		"firstTimestamp": now, "lastTimestamp": now, "count": 1,
	}
	st, _, err := c.client.request(ctx, http.MethodPost, "/api/v1/namespaces/"+namespace+"/events", event)
	if (err != nil || st/100 != 2 && st != http.StatusConflict) && c.logf != nil {
		c.logf("%s %s/%s: could not create an event for %s (status %d)", strings.ToLower(about.kind), namespace, about.name, reason, st)
	}
}

func objectCreated(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	return stringField(meta, "creationTimestamp")
}
