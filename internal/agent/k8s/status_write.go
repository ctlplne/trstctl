// SPDX-License-Identifier: BUSL-1.1

package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// statusWriteAttempts bounds how often one status is written again after a conflict.
const statusWriteAttempts = 4

// writeStatus stores obj's status at path, which names the object. what names it in errors.
//
// Kubernetes refuses a status when the object changed after it was read. The controller
// works from its watch cache, so its own previous write is often the change: a Certificate
// then stayed not Ready, and the log called its issuance failed, until the next pass. The
// status is written to the object as it is now instead, unless that is another object of
// the same name or its spec changed: the controller gets such an object by its own event.
// It returns the stored object, or nil when there was none to write to any more.
func (c *IssuerController) writeStatus(ctx context.Context, what, path string, obj map[string]any) (map[string]any, error) {
	for attempt := 1; ; attempt++ {
		st, body, err := c.client.request(ctx, http.MethodPut, path+"/status", obj)
		if err != nil {
			return nil, err
		}
		if st/100 == 2 {
			var stored map[string]any
			if err := json.Unmarshal(body, &stored); err != nil {
				return nil, fmt.Errorf("k8s: decode updated %s: %w", what, err)
			}
			return stored, nil
		}
		if st != http.StatusConflict || attempt == statusWriteAttempts {
			return nil, fmt.Errorf("k8s: update %s status: %d: %s", what, st, string(body))
		}
		st, body, err = c.client.request(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		if st == http.StatusNotFound {
			return nil, nil
		}
		if st/100 != 2 {
			return nil, fmt.Errorf("k8s: read %s after a conflict: %d: %s", what, st, string(body))
		}
		var current map[string]any
		if err := json.Unmarshal(body, &current); err != nil {
			return nil, fmt.Errorf("k8s: decode %s after a conflict: %w", what, err)
		}
		if objectUID(current) != objectUID(obj) || objectSpecHash(current) != objectSpecHash(obj) {
			return nil, nil
		}
		current["status"] = obj["status"]
		obj = current
	}
}

func objectUID(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	return stringField(meta, "uid")
}

func objectSpecHash(obj map[string]any) string {
	spec, _ := obj["spec"].(map[string]any)
	return nativeSpecHash(spec)
}
