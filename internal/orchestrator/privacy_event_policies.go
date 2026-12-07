// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"encoding/json"
	"fmt"

	"trstctl.com/trstctl/internal/events"
)

// The PQC TLS-posture rollback request is a core (free) orchestrator event, so
// its closed privacy policies register here and not behind the ee/ seam. These
// payloads mirror the package-private wire structs by JSON field name and kind
// only; behavior and validation stay with the owning code. Schema v2 binds a
// host rollback to its assigned agent and v3 adds the pinned agent's role
// (A104); each older shape stays closed for retained events.
type tlsRollbackPrivacyIntentV1 struct {
	TargetID       string          `json:"target_id"`
	AssetIDs       []string        `json:"asset_ids"`
	IdempotencyKey string          `json:"idempotency_key"`
	Payload        json.RawMessage `json:"payload"`
}

type tlsRollbackPrivacyRequestedV1 struct {
	RunID   string                       `json:"run_id"`
	Intents []tlsRollbackPrivacyIntentV1 `json:"intents"`
}

type tlsRollbackPrivacyIntentV2 struct {
	TargetID        string          `json:"target_id"`
	AssetIDs        []string        `json:"asset_ids"`
	IdempotencyKey  string          `json:"idempotency_key"`
	Payload         json.RawMessage `json:"payload"`
	RequiredAgentID string          `json:"required_agent_id,omitempty"`
}

type tlsRollbackPrivacyRequestedV2 struct {
	RunID   string                       `json:"run_id"`
	Intents []tlsRollbackPrivacyIntentV2 `json:"intents"`
}

type tlsRollbackPrivacyIntentV3 struct {
	TargetID          string          `json:"target_id"`
	AssetIDs          []string        `json:"asset_ids"`
	IdempotencyKey    string          `json:"idempotency_key"`
	Payload           json.RawMessage `json:"payload"`
	RequiredAgentID   string          `json:"required_agent_id,omitempty"`
	RequiredAgentRole string          `json:"required_agent_role,omitempty"`
}

type tlsRollbackPrivacyRequestedV3 struct {
	RunID   string                       `json:"run_id"`
	Intents []tlsRollbackPrivacyIntentV3 `json:"intents"`
}

func init() {
	rules := []events.PrivacyFieldRule{{Path: "/intents/*/payload", Mode: events.PrivacyFieldOpaqueExact}}
	policies := []struct {
		version int
		shape   events.PrivacyPayloadShape
	}{
		{1, events.PrivacyPayloadShapeOf[tlsRollbackPrivacyRequestedV1]()},
		{2, events.PrivacyPayloadShapeOf[tlsRollbackPrivacyRequestedV2]()},
		{3, events.PrivacyPayloadShapeOf[tlsRollbackPrivacyRequestedV3]()},
	}
	for _, p := range policies {
		if err := events.RegisterPrivacyEventPolicy(licensedCryptoMigrationTLSRollbackRequestedEvent, p.version,
			events.PrivacyEventPolicy{Rules: rules, PayloadShape: p.shape, RejectSubjectData: true}); err != nil {
			panic(fmt.Sprintf("orchestrator: register privacy policy for %s v%d: %v",
				licensedCryptoMigrationTLSRollbackRequestedEvent, p.version, err))
		}
	}
}
