// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const signTokenCommandTimeout = 10 * time.Second

type signTokenCommand struct {
	path    string
	timeout time.Duration
}

type signTokenCommandIntent struct {
	KeyHandle string `json:"key_handle"`
	Purpose   int32  `json:"purpose"`
	Hash      string `json:"hash"`
	Padding   string `json:"padding"`
	DigestB64 string `json:"digest_b64"`
	// MessageB64 is the content the digest was taken over, when the caller
	// had it and it fits signTokenCommandMessageLimit: a to-be-signed
	// certificate or CRL body, or the canonical gated-destruction request.
	MessageB64 string `json:"message_b64,omitempty"`
	// MessageOmitted says why message_b64 is absent: "too_large", or
	// "unavailable" when the signing path holds only the digest.
	MessageOmitted string `json:"message_omitted,omitempty"`
	// TenantID, Principal and OperationID name the request the signature is
	// for when the signing path knows them, so the authority can check the
	// recorded operation and hold its principal to account. The control plane
	// asserts them; an authority must verify them against its own records.
	TenantID    string `json:"tenant_id,omitempty"`
	Principal   string `json:"principal,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// signTokenCommandMessageLimit bounds the content handed to the helper.
const signTokenCommandMessageLimit = 4 << 20

func newSignTokenCommand(path string) signTokenCommand {
	return signTokenCommand{path: path, timeout: signTokenCommandTimeout}
}

// Authorize asks an independent approval-token authority to mint the signer token
// for this exact digest tuple. The command receives structured intent JSON on
// stdin and writes the raw token as base64 on stdout.
//
// This process starts the command and chooses its input, so the command is
// only a messenger. The decision belongs to an authority outside this
// process's reach, which must hash message_b64 itself, compare the result
// with digest_b64, and decide on what the content says. A command that mints
// from the digest alone approves whatever a compromised control plane hashes.
func (p signTokenCommand) Authorize(intent crypto.SignIntent) ([]byte, error) {
	if strings.TrimSpace(p.path) == "" {
		return nil, errPrivilegedSignerAuthorizationRequired
	}
	timeout := p.timeout
	if timeout <= 0 {
		timeout = signTokenCommandTimeout
	}
	wire := signTokenCommandIntent{
		KeyHandle: intent.KeyHandle,
		Purpose:   intent.Purpose,
		Hash:      string(intent.Hash),
		Padding:   string(intent.Padding),
		DigestB64: base64.StdEncoding.EncodeToString(intent.Digest),

		TenantID:    intent.Approval.TenantID,
		Principal:   intent.Approval.Principal,
		OperationID: intent.Approval.OperationID,
	}
	switch {
	case len(intent.Message) == 0:
		wire.MessageOmitted = "unavailable"
	case len(intent.Message) > signTokenCommandMessageLimit:
		wire.MessageOmitted = "too_large"
	default:
		wire.MessageB64 = base64.StdEncoding.EncodeToString(intent.Message)
	}
	payload, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("marshal signer authorization intent: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.path) // #nosec G204 -- operator-configured token-helper command (CWE-78)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, fmt.Errorf("signer authorization command timed out: %w", ctx.Err())
	}
	if err != nil {
		return nil, fmt.Errorf("signer authorization command: %w", err)
	}
	defer secret.Wipe(out)
	tokenB64 := bytes.TrimSpace(out)
	token := make([]byte, base64.StdEncoding.DecodedLen(len(tokenB64)))
	n, err := base64.StdEncoding.Decode(token, tokenB64)
	if err != nil {
		secret.Wipe(token)
		return nil, fmt.Errorf("decode signer authorization token: %w", err)
	}
	token = token[:n]
	if len(token) == 0 {
		secret.Wipe(token)
		return nil, fmt.Errorf("signer authorization command returned an empty token")
	}
	return token, nil
}
