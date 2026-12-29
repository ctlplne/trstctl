// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// sayInventoryLimits tells the reader when an inventory answer holds less than it counts: the
// server read only part of a source, or the list shows the first rows of a longer one.
func sayInventoryLimits(stderr io.Writer, cmd Command, body []byte) {
	if len(cmd.Name) < 2 || (cmd.Name[0] != "nhi" || cmd.Name[1] != "inventory") &&
		(cmd.Name[0] != "owners" || (cmd.Name[1] != "attribution" && cmd.Name[1] != "unowned")) {
		return
	}
	var answer struct {
		Items        []json.RawMessage `json:"items"`
		ItemsTotal   int               `json:"items_total"`
		Notice       string            `json:"notice"`
		Records      []json.RawMessage `json:"records"`
		RecordsTotal int               `json:"records_total"`
		RecordsNote  string            `json:"records_notice"`
	}
	if json.Unmarshal(body, &answer) != nil {
		return
	}
	if note := strings.TrimSpace(answer.Notice + answer.RecordsNote); note != "" {
		_, _ = fmt.Fprintln(stderr, note)
	}
	if answer.ItemsTotal > len(answer.Items) {
		_, _ = fmt.Fprintf(stderr, "Showing the first %d of %d records. The counts cover all of them.\n", len(answer.Items), answer.ItemsTotal)
	}
	if answer.RecordsTotal > len(answer.Records) {
		_, _ = fmt.Fprintf(stderr, "Listing the first %d of %d records without an owner. The count covers all of them.\n", len(answer.Records), answer.RecordsTotal)
	}
}
