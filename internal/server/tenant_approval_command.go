// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// tenantApprovalCommandTimeout bounds one round trip to a tenant's approver.
// It stays inside the signer call's own 30 s budget.
const tenantApprovalCommandTimeout = 20 * time.Second

// tenantApprovalCommand carries a signing request to the tenant's own
// approver (zero-trust operator mode). This process starts the command and
// chooses its input, so the command is only a messenger: the approver key and
// the policy that decides live on the tenant's side, and the signer accepts
// nothing but an approval signed by the key it pins for that tenant.
type tenantApprovalCommand struct {
	path    string
	timeout time.Duration
}

func newTenantApprovalCommand(path string) tenantApprovalCommand {
	return tenantApprovalCommand{path: path, timeout: tenantApprovalCommandTimeout}
}

// ApproveTenantSign writes the request JSON to the command's stdin and reads
// the approval as base64 from its stdout. A refusal by the tenant is a
// non-zero exit; its stderr is the reason and is returned to the caller.
func (p tenantApprovalCommand) ApproveTenantSign(tenantID string, intent crypto.SignIntent) ([]byte, error) {
	request, err := crypto.MarshalTenantSignRequest(tenantID, intent)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.path) // #nosec G204 -- operator-configured messenger command (CWE-78)
	cmd.Stdin = bytes.NewReader(request)
	var stderr bytes.Buffer
	cmd.Stderr = &limitedBuffer{buffer: &stderr, remaining: 2048}
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("tenant approval command timed out: %w", ctx.Err())
	}
	if err != nil {
		if reason := bytes.TrimSpace(stderr.Bytes()); len(reason) != 0 {
			return nil, fmt.Errorf("the tenant's approver refused: %s", reason)
		}
		return nil, fmt.Errorf("tenant approval command: %w", err)
	}
	approval, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(out)))
	if err != nil {
		return nil, fmt.Errorf("decode tenant approval: %w", err)
	}
	if len(approval) == 0 {
		return nil, errors.New("tenant approval command returned no approval")
	}
	return approval, nil
}

// limitedBuffer keeps the first remaining bytes written and drops the rest.
type limitedBuffer struct {
	buffer    *bytes.Buffer
	remaining int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if keep := min(len(p), l.remaining); keep > 0 {
		l.buffer.Write(p[:keep])
		l.remaining -= keep
	}
	return len(p), nil
}
