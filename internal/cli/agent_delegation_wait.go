// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// "agent-delegation issuance wait" reads an issuance receipt until it has ended.

func agentDelegationWaitUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli agent-delegation issuance wait --issuance_id <id> [--for 2m]")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli agent-delegation issuance wait --issuance_id 0192f0c4-0000-7000-8000-000000000000")
	_, _ = fmt.Fprintln(w, "\nPrints the receipt once it has ended. Exit 0 when the credential was issued, 3 when the request was refused (the answer says why), 1 otherwise.")
}

// runAgentDelegationWait runs "issuance get" with the same global options until
// the answer is no longer pending. args is the whole command line and at the
// position of its "wait" word.
func runAgentDelegationWait(ctx context.Context, args []string, at int, env Env, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("agent-delegation issuance wait", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("issuance_id", "", "the receipt that 'agent-delegation issue' answered")
	limit := fs.Duration("for", 2*time.Minute, "how long to wait")
	if err := fs.Parse(args[at+1:]); err != nil {
		return 2
	}
	if *id == "" || fs.NArg() != 0 {
		agentDelegationWaitUsage(stderr)
		return 2
	}
	get := append(slices.Clone(args[:at]), "get", "--issuance_id", *id)
	ctx, cancel := context.WithTimeout(ctx, *limit)
	defer cancel()
	for pause := 250 * time.Millisecond; ; pause = min(2*pause, 3*time.Second) {
		var answer bytes.Buffer
		if code := Run(ctx, get, env, strings.NewReader(""), &answer, stderr); code != 0 {
			return code
		}
		var receipt struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(answer.Bytes(), &receipt); err != nil {
			_, _ = fmt.Fprintf(stderr, "error: the receipt cannot be read: %v\n", err)
			return 1
		}
		if receipt.Status != "pending" {
			_, _ = stdout.Write(answer.Bytes())
			switch receipt.Status {
			case "issued":
				return 0
			case "refused":
				return 3
			}
			return 1
		}
		select {
		case <-ctx.Done():
			_, _ = stdout.Write(answer.Bytes())
			_, _ = fmt.Fprintf(stderr, "error: still pending after %s; wait again\n", *limit)
			return 1
		case <-time.After(pause):
		}
	}
}
