// SPDX-License-Identifier: BUSL-1.1

package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// withoutSecretValueDigest keeps comparison evidence out of audit views,
// including records written before keyed evidence was available.
func withoutSecretValueDigest(eventType string, data []byte) ([]byte, error) {
	switch eventType {
	case "auth.local.administrator_invitation.issued", "auth.local.member_invitation.issued", "auth.local.provider_invitation.issued":
		return withoutLocalCredentialMaterial(data, "code_hash", "command_digest")
	case "auth.local.administrator_invitation.accepted", "auth.local.member_invitation.accepted", "auth.local.provider_invitation.accepted":
		return withoutLocalCredentialMaterial(data, "sealed_hash", "acceptance_digest")
	case localCredentialSetEvent:
		return withoutLocalCredentialMaterial(data, "hash", "sealed_hash")
	case "auth.local.passkey.registered", "auth.local.passkey.used":
		return withoutLocalCredentialMaterial(data, "sealed_verifier", "user_handle", "credential_id")
	case "secret.copy.removal_requested":
		return withoutLocalCredentialMaterial(data, "seen")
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

// sealedWord stands where an audit view withholds a sealed value.
var sealedWord = json.RawMessage(`"sealed"`)

// sealedValueField reports whether a payload field of this name carries sealed,
// wrapped or encrypted material. Facts about such material, such as when it was
// sealed or its digest, are not the material.
func sealedValueField(name string) bool {
	if strings.EqualFold(name, "key_pem") {
		return true // a private key on its way to a connector
	}
	words := strings.Split(strings.ToLower(name), "_")
	switch words[len(words)-1] {
	case "at", "sha256", "digest", "floor", "results", "opened", "copies", "file":
		return false
	}
	return slices.ContainsFunc(words, func(word string) bool {
		return word == "sealed" || word == "ciphertext" || word == "wrapped" || word == "encrypted"
	})
}

// A "payload" holds another document as base64, which hides its field names.
var sealedHints = [][]byte{[]byte("sealed"), []byte("ciphertext"), []byte("wrapped"), []byte("encrypted"),
	[]byte("key_pem"), []byte(`"payload"`)}

// withoutSealedValues keeps sealed material out of audit views and exports. A
// reader learns that the field was there, never what it held. An export lives
// for years and leaves the deployment; the key that seals the value may not
// stay secret that long.
func withoutSealedValues(data []byte) ([]byte, error) {
	if !slices.ContainsFunc(sealedHints, func(hint []byte) bool { return bytes.Contains(data, hint) }) || !json.Valid(data) {
		return data, nil
	}
	hidden, changed, err := hideSealed(data)
	if err != nil || !changed {
		return data, err
	}
	return hidden, nil
}

// hideSealed walks objects and arrays, keeping every other value's own bytes.
func hideSealed(data json.RawMessage) (json.RawMessage, bool, error) {
	trimmed := bytes.TrimSpace(data)
	changed := false
	switch {
	case len(trimmed) == 0:
		return data, false, nil
	case trimmed[0] == '{':
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil {
			return nil, false, fmt.Errorf("audit: invalid event payload")
		}
		for name, value := range object {
			if (sealedValueField(name) && holdsMaterial(value)) || (name == "payload" && carriesSealed(value)) {
				object[name], changed = sealedWord, true
				continue
			}
			next, inner, err := hideSealed(value)
			if err != nil {
				return nil, false, err
			}
			if inner {
				object[name], changed = next, true
			}
		}
		if !changed {
			return data, false, nil
		}
		out, err := json.Marshal(object)
		return out, true, err
	case trimmed[0] == '[':
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, false, fmt.Errorf("audit: invalid event payload")
		}
		for i, value := range list {
			next, inner, err := hideSealed(value)
			if err != nil {
				return nil, false, err
			}
			if inner {
				list[i], changed = next, true
			}
		}
		if !changed {
			return data, false, nil
		}
		out, err := json.Marshal(list)
		return out, true, err
	}
	return data, false, nil
}

// holdsMaterial reports whether a value could be sealed material: a non-empty
// string, object or list. A flag or a count under such a name stays.
func holdsMaterial(value json.RawMessage) bool {
	switch string(bytes.TrimSpace(value)) {
	case `""`, `{}`, `[]`, `null`, `"sealed"`:
		return false
	}
	first := bytes.TrimSpace(value)[0]
	return first == '"' || first == '{' || first == '['
}

// carriesSealed reports whether a base64 command body, such as the one a
// deployment keeps for its connector, holds sealed material. The whole body is
// then withheld: a part of it cannot be replaced without rewriting the rest.
func carriesSealed(value json.RawMessage) bool {
	var body []byte
	if json.Unmarshal(value, &body) != nil || !json.Valid(body) {
		return false
	}
	_, changed, err := hideSealed(body)
	return changed || err != nil
}
