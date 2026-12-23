// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"net/http"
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
