// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// agentTrustUnprovisionedMessage is the signer's refusal text when it holds no
// verdict-key trust at all for the requested key ID.
const agentTrustUnprovisionedMessage = "AGID verdict key must be provisioned locally by the signer operator"

// IsAgentTrustUnprovisioned reports whether err is the signer's answer that it
// has no trust for the requested verdict key yet (first provisioning). It is
// false for every other refusal, in particular a key that conflicts with trust
// the signer already holds, so callers can tell "never provisioned" from
// "changed or tampered".
func IsAgentTrustUnprovisioned(err error) bool {
	st, ok := status.FromError(err)
	return ok && st.Code() == codes.PermissionDenied && st.Message() == agentTrustUnprovisionedMessage
}
