// SPDX-License-Identifier: BUSL-1.1

package secretsync

import (
	"errors"
	"net"
	"net/http"
)

// The closed causes of a call to a destination that did not succeed. They say
// where the call stopped and never carry the destination's own text.
const (
	CauseCredentialRefused = "credential_refused" // #nosec G101 -- the name of a cause, not a credential (CWE-798)
	CauseMountMissing      = "mount_missing"
	CauseUnreachable       = "target_unreachable"
	CauseRightMissing      = "right_missing"
)

// FailureCause names why a destination call failed, or "" when the error
// does not say.
func FailureCause(err error) string {
	if RightMissing(err) {
		return CauseRightMissing
	}
	switch statusCode(err) {
	case http.StatusUnauthorized, http.StatusForbidden:
		return CauseCredentialRefused
	case http.StatusNotFound:
		return CauseMountMissing
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return CauseUnreachable
	}
	return ""
}
