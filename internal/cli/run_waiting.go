// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"fmt"
	"io"
)

// sayRunWaiting repeats on stderr what a queued discovery run waits for, so a run that
// does not start is not a silent "queued" in the JSON.
func sayRunWaiting(stderr io.Writer, cmd Command, body []byte) {
	if len(cmd.Name) < 2 || cmd.Name[0] != "discovery" || cmd.Name[1] != "runs" {
		return
	}
	var answer struct {
		WaitingFor string `json:"waiting_for"`
		Items      []struct {
			ID         string `json:"id"`
			WaitingFor string `json:"waiting_for"`
		} `json:"items"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return
	}
	if answer.WaitingFor != "" {
		_, _ = fmt.Fprintln(stderr, answer.WaitingFor)
	}
	for _, item := range answer.Items {
		if item.WaitingFor != "" {
			_, _ = fmt.Fprintf(stderr, "run %s: %s\n", item.ID, item.WaitingFor)
		}
	}
}
