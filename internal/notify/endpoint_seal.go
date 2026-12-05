// SPDX-License-Identifier: BUSL-1.1

package notify

import (
	"context"
	"net/url"
	"strings"
)

// EndpointOpener opens a tenant channel's sealed endpoint URL for one delivery
// (C0294). For a Slack or Teams channel the incoming-webhook URL is the
// credential, so the event log and read model hold only its redacted form.
type EndpointOpener interface {
	OpenNotificationEndpoint(ctx context.Context, tenantID, channelID string, sealed []byte) (string, error)
}

// EndpointSealAAD binds a sealed channel endpoint to its tenant and channel, so
// the blob cannot be moved to another channel and still open.
func EndpointSealAAD(tenantID, channelID string) []byte {
	return []byte(tenantID + "/notification-channel-endpoint/" + channelID)
}

// RedactEndpoint keeps the scheme and host of an endpoint URL and drops its
// path, query and fragment, the part that carries the secret in an
// incoming-webhook URL. It is idempotent. An endpoint with nothing past the
// host is returned unchanged; anything unparsable is replaced whole.
func RedactEndpoint(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "[redacted]"
	}
	base := u.Scheme + "://" + u.Host
	if (u.Path == "" || u.Path == "/" || u.Path == "/…") && u.RawQuery == "" && u.Fragment == "" && u.User == nil {
		if u.Path == "/…" {
			return base + "/…"
		}
		return base
	}
	return base + "/…"
}

// EndpointCarriesSecret reports whether a family's endpoint URL is itself the
// credential, so the channel must not be stored with it in clear.
func EndpointCarriesSecret(channelType string) bool {
	switch strings.ToLower(strings.TrimSpace(channelType)) {
	case "slack", "msteams":
		return true
	}
	return false
}
