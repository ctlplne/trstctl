// SPDX-License-Identifier: BUSL-1.1

package kmip

import (
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// The KMIP server is part of the free core, so its closed privacy policies
// register here and every build that links the server (full and core-only)
// accepts its replay-state and audit-shaped events. The payload types mirror
// the exact JSON the server appends; a payload with an unknown field is
// refused at append time.

type privacyStateEvent struct {
	ID          string `json:"id"`
	Owner       string `json:"owner,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"`
	State       string `json:"state,omitempty"`
	Version     int    `json:"version,omitempty"`
	SealedKey   []byte `json:"sealed_key,omitempty"`
	ObjectType  string `json:"object_type,omitempty"`
	Length      int    `json:"length,omitempty"`
	UsageMask   int32  `json:"usage_mask,omitempty"`
	Link        string `json:"link,omitempty"`
	PublicKey   []byte `json:"public_key,omitempty"`
	Extractable *bool  `json:"extractable,omitempty"`
}

// privacyAttributesEvent is the set of attributes a KMIP client gave an
// object: names, contact information and x- custom values are client text,
// which erasure clears.
type privacyAttributesEvent struct {
	ID          string                   `json:"id"`
	Names       []string                 `json:"names,omitempty"`
	Contact     string                   `json:"contact_information,omitempty"`
	Custom      []privacyCustomAttribute `json:"custom,omitempty"`
	Extractable *bool                    `json:"extractable,omitempty"`
}

type privacyCustomAttribute struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type privacyUnauthenticated struct {
	Operation string `json:"op"`
}

// The kmip.object.* audit payloads name the acting client (C0136). Events
// recorded before that carry no client.
type privacyObjectCreated struct {
	ID        string `json:"id"`
	Algorithm string `json:"alg"`
	Client    string `json:"client,omitempty"`
}

type privacyObjectRekeyed struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Client  string `json:"client,omitempty"`
}

type privacyObjectTransitioned struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Client string `json:"client,omitempty"`
}

type privacyObjectDestroyed struct {
	ID     string `json:"id"`
	Client string `json:"client,omitempty"`
}

// A key or signature that left the server, and a refused operation (N0039).
type privacyObjectReleased struct {
	ID        string `json:"id"`
	Algorithm string `json:"alg"`
	Version   int    `json:"version,omitempty"`
	Type      string `json:"type,omitempty"`
	Hash      string `json:"hash,omitempty"`
	Client    string `json:"client,omitempty"`
}

type privacyObjectDenied struct {
	Operation string `json:"op"`
	ID        string `json:"id"`
	Reason    string `json:"reason"`
	Client    string `json:"client,omitempty"`
}

func rejectingPrivacyPolicy[T any](rules ...events.PrivacyFieldRule) events.PrivacyEventPolicy {
	return events.PrivacyEventPolicy{
		Rules:             rules,
		PayloadShape:      events.PrivacyPayloadShapeOf[T](),
		RejectSubjectData: true,
	}
}

func init() {
	rule := func(path string, mode events.PrivacyFieldMode) events.PrivacyFieldRule {
		return events.PrivacyFieldRule{Path: path, Mode: mode}
	}
	policies := []struct {
		eventType string
		policy    events.PrivacyEventPolicy
	}{
		{"kmip.state.object.created", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.registered", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.rekeyed", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.revoked", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.destroyed", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.activated", rejectingPrivacyPolicy[privacyStateEvent]()},
		{"kmip.state.object.attributes", events.PrivacyEventPolicy{
			Rules: []events.PrivacyFieldRule{
				rule("/id", events.PrivacyFieldOpaqueExact),
				rule("/names/*", events.PrivacyFieldFreeTextClear),
				rule("/contact_information", events.PrivacyFieldFreeTextClear),
				rule("/custom/*/name", events.PrivacyFieldFreeTextClear),
				rule("/custom/*/value", events.PrivacyFieldFreeTextClear),
			},
			PayloadShape: events.PrivacyPayloadShapeOf[privacyAttributesEvent](),
		}},
		{"kmip.unauthenticated", rejectingPrivacyPolicy[privacyUnauthenticated]()},
		{"kmip.object.created", rejectingPrivacyPolicy[privacyObjectCreated]()},
		{"kmip.object.registered", rejectingPrivacyPolicy[privacyObjectCreated]()},
		{"kmip.object.rekeyed", rejectingPrivacyPolicy[privacyObjectRekeyed]()},
		{"kmip.object.revoke", rejectingPrivacyPolicy[privacyObjectTransitioned]()},
		{"kmip.object.destroyed", rejectingPrivacyPolicy[privacyObjectDestroyed]()},
		{"kmip.object.activated", rejectingPrivacyPolicy[privacyObjectTransitioned]()},
		{"kmip.object.attributes_changed", rejectingPrivacyPolicy[privacyObjectDestroyed]()},
		{"kmip.object.get", rejectingPrivacyPolicy[privacyObjectReleased]()},
		{"kmip.object.signed", rejectingPrivacyPolicy[privacyObjectReleased]()},
		{"kmip.object.denied", rejectingPrivacyPolicy[privacyObjectDenied]()},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(p.eventType, 1, p.policy); err != nil {
			panic(fmt.Sprintf("kmip: register privacy policy for %s v1: %v", p.eventType, err))
		}
	}
}
