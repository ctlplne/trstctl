// SPDX-License-Identifier: BUSL-1.1

package auth

import (
	"bytes"
	"strings"
)

// An assistant key is a key that somebody made for an AI assistant. It is accepted by the
// assistant interface alone. Two things keep every other place from taking it for an
// ordinary access key, also a release that does not know it: the key does not start with
// TokenPrefix, and its stored hash is not the hash that an access key is looked up by.
const (
	// AssistantKeyPrefix marks an assistant key.
	AssistantKeyPrefix = "trsta_"
	// AssistantSubjectPrefix starts the subject of every assistant key, so the audit log
	// shows its calls as an assistant's and never as a person's.
	AssistantSubjectPrefix = "assistant:"
	assistantHashPrefix    = "assistant:"
)

// GenerateAssistantKey creates a new assistant key and the hash to store for it. The
// caller wipes raw after use.
func GenerateAssistantKey() (raw []byte, hash string, err error) {
	raw, _, err = generateTokenWithPrefix(AssistantKeyPrefix)
	if err != nil {
		return nil, "", err
	}
	hash, err = HashAssistantKey(raw)
	if err != nil {
		clear(raw)
		return nil, "", err
	}
	return raw, hash, nil
}

// HashAssistantKey is the lookup hash of an assistant key.
func HashAssistantKey(raw []byte) (string, error) {
	sum, err := HashAPIToken(raw)
	if err != nil {
		return "", err
	}
	return assistantHashPrefix + sum, nil
}

// IsAssistantKey reports whether a presented bearer is an assistant key.
func IsAssistantKey(raw []byte) bool { return bytes.HasPrefix(raw, []byte(AssistantKeyPrefix)) }

// AssistantSubject is the subject of the assistant key called name.
func AssistantSubject(name string) string {
	name = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), AssistantSubjectPrefix))
	if name == "" {
		return ""
	}
	return AssistantSubjectPrefix + name
}
