// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"encoding/json"
	"fmt"
)

// withoutSecretValueDigest keeps comparison evidence out of audit views,
// including records written before keyed evidence was available.
func withoutSecretValueDigest(eventType string, data []byte) ([]byte, error) {
	switch eventType {
	case "auth.local.administrator_invitation.issued":
		return withoutLocalCredentialMaterial(data, "code_hash", "command_digest")
	case "auth.local.administrator_invitation.accepted":
		return withoutLocalCredentialMaterial(data, "sealed_hash", "acceptance_digest")
	case localCredentialSetEvent:
		return withoutLocalCredentialMaterial(data, "hash", "sealed_hash")
	case "auth.local.passkey.registered", "auth.local.passkey.used":
		return withoutLocalCredentialMaterial(data, "sealed_verifier", "user_handle", "credential_id")
	}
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

// localCredentialSetEvent is auth.local.credential.set. Its payload carries the
// administrator's passphrase credential (sealed since schema 2, an Argon2id
// hash in clear in schema 1), which no audit view, export, feed or archive may
// show: a passphrase hash is an offline guessing oracle.
const localCredentialSetEvent = "auth.local.credential.set" // #nosec G101 -- an event type name, not a credential (CWE-798)

// withoutLocalCredentialMaterial retains the event evidence without exposing
// its verifier, passphrase hash or authenticator tracking identifiers.
func withoutLocalCredentialMaterial(data []byte, fields ...string) ([]byte, error) {
	if len(data) == 0 {
		return data, nil
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("audit: invalid local credential payload")
	}
	if payload == nil {
		return data, nil
	}
	removed := false
	for _, field := range fields {
		if _, found := payload[field]; found {
			delete(payload, field)
			removed = true
		}
	}
	if !removed {
		return data, nil
	}
	return json.Marshal(payload)
}
