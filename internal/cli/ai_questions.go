// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/assistant"
)

// runAIQuestions prints what an assistant can answer and the scopes of the key that each
// answer needs. It asks no server: the table is the one this build was tested against.
func runAIQuestions(args []string, stdout, stderr io.Writer) int {
	if commandHelpRequested(args) {
		_, _ = fmt.Fprintln(stdout, "usage: trstctl-cli ai questions")
		_, _ = fmt.Fprintln(stdout, "")
		_, _ = fmt.Fprintln(stdout, "List the questions an AI assistant can answer, the tool that answers each and the")
		_, _ = fmt.Fprintln(stdout, "scopes its key needs. read_scopes is what a read-only key for an assistant holds.")
		return 0
	}
	if len(args) > 0 {
		_, _ = fmt.Fprintln(stderr, "error: ai questions takes no arguments")
		return 2
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(map[string]any{"questions": assistant.Questions(), "read_scopes": assistant.ReadScopes()}); err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}
