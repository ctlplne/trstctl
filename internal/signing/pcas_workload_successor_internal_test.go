// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"testing"

	signerpb "trstctl.com/trstctl/internal/signing/proto"
)

// TestWorkloadHeldSuccessorIsBulkheaded: the typed possession-signing RPC takes an
// in-flight slot like the other key-using RPCs.
func TestWorkloadHeldSuccessorIsBulkheaded(t *testing.T) {
	if !expensiveMethods[signerpb.SignerService_SignPCASWorkloadHeldSuccessor_FullMethodName] {
		t.Fatal("SignPCASWorkloadHeldSuccessor is not in the bulkheaded method set")
	}
}
