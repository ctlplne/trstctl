// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"encoding/json"
	"errors"
	"net/http"

	"trstctl.com/trstctl/internal/connector/paloalto"
)

// A paloalto destination that names an inspection rule does its own phases of an
// ordered rollout; one that does not is an ordinary deployment target.
func init() {
	RegisterRolloutDestination("paloalto", func(config json.RawMessage, credentials Material, _ *http.Client) (RolloutDestination, error) {
		if !paloalto.IsInspectionDestination(config) {
			return RolloutDestination{}, ErrNotThisRolloutUse
		}
		settings, err := paloalto.ParseInspectionSettings(config)
		if err != nil {
			return RolloutDestination{}, err
		}
		apiKey := credentials[settings.APIKeyRef]
		if len(apiKey) == 0 {
			return RolloutDestination{}, errors.New("the job redeemed no API key for the destination's api_key_ref")
		}
		destination, closeDestination, err := paloalto.OpenInspection(config, apiKey, credentials[settings.PeerAPIKeyRef])
		if err != nil {
			return RolloutDestination{}, err
		}
		return RolloutDestination{Destination: destination, Grant: destination.Capabilities(), Close: closeDestination}, nil
	})
}
