// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"

	"trstctl.com/trstctl/internal/cloudanswer"
)

type sentValueContextKey struct{}

// withSent keeps the delivered value beside the call, so that a destination's answer that
// repeats it is stored without it.
func withSent(ctx context.Context, value []byte) context.Context {
	return context.WithValue(ctx, sentValueContextKey{}, value)
}

// refusalReason is the destination's named reason, without the value and without the
// credentials of the request, in the forms that a destination may repeat.
func refusalReason(req *http.Request, resp *http.Response, raw []byte) string {
	sent := [][]byte{[]byte(req.Header.Get("Authorization")), []byte(req.Header.Get("X-Amz-Security-Token")),
		[]byte(req.Header.Get("PRIVATE-TOKEN")), []byte(req.Header.Get("X-Vault-Token"))}
	if value, _ := req.Context().Value(sentValueContextKey{}).([]byte); len(value) != 0 {
		std := base64.StdEncoding.AppendEncode(nil, value)
		urlSafe := base64.RawURLEncoding.AppendEncode(nil, value)
		defer clear(std)
		defer clear(urlSafe)
		sent = append(sent, value, std, urlSafe, []byte(url.QueryEscape(string(value))))
	}
	return cloudanswer.Reason(resp.StatusCode, resp.Header, raw, sent...)
}

// RefusalText says why a delivery did not succeed, in the destination's own words where it
// answered, or "" when the error says nothing that a person can act on.
func RefusalText(err error) string {
	var answered interface{ ProviderReason() string }
	if errors.As(err, &answered) && answered.ProviderReason() != "" {
		return "the target answered " + answered.ProviderReason()
	}
	if FailureCause(err) == CauseUnreachable {
		return "the target could not be reached; check its address and the network path"
	}
	return ""
}
