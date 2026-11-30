// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"encoding/json"
	"fmt"
)

// withoutSecretValueDigest keeps comparison evidence out of audit views,
// including records written before keyed evidence was available.
func withoutSecretValueDigest(eventType string, data []byte) ([]byte, error) {
	if eventType != "secret.sync.queued" && eventType != "secret.rotated" {
		return data, nil
	}
	if len(data) == 0 {
		return data, nil
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("audit: invalid secret event payload")
	}
	if payload == nil {
		return data, nil
	}
	if eventType == "secret.sync.queued" {
		if _, present := payload["value_digest"]; !present {
			return data, nil
		}
		delete(payload, "value_digest")
	} else if raw, ok := payload["sync"]; ok && string(raw) != "null" {
		var syncPayload map[string]json.RawMessage
		if err := json.Unmarshal(raw, &syncPayload); err != nil || syncPayload == nil {
			return nil, fmt.Errorf("audit: invalid secret sync payload")
		}
		if _, present := syncPayload["value_digest"]; !present {
			return data, nil
		}
		delete(syncPayload, "value_digest")
		encoded, err := json.Marshal(syncPayload)
		if err != nil {
			return nil, err
		}
		payload["sync"] = encoded
	} else {
		return data, nil
	}
	return json.Marshal(payload)
}
