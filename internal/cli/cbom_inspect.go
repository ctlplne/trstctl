// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"trstctl.com/trstctl/internal/cbom"
)

func inspectImportUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli cbom inspect-import --source <vendor:name|source:name|image:name> -f <file> [--offset <number>]")
	_, _ = fmt.Fprintln(w, "Preview inventory changes offline. Use next_offset to read more paths from the same file. The input digest covers the JSON document without outer whitespace. Verify supplier signatures separately.")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli cbom inspect-import --source vendor:payments -f payments.cdx.json")
}

func runInspectImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom inspect-import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	source := fs.String("source", "", "the source that will own the import")
	file := fs.String("f", "", "a CycloneDX JSON file")
	offset := fs.Int("offset", 0, "number of review entries to skip")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *offset < 0 || *file == "" || (!strings.HasPrefix(*source, "vendor:") && !strings.HasPrefix(*source, "image:") && !strings.HasPrefix(*source, "source:")) {
		inspectImportUsage(stderr)
		return 2
	}
	raw, err := readCBOMVerifyFile(*file)
	if err == nil && len(raw) > cbom.MaxImportBytes {
		err = fmt.Errorf("input exceeds the 32 MiB import limit")
	}
	var doc json.RawMessage
	if err == nil {
		err = json.Unmarshal(raw, &doc)
	}
	var bom cbom.ImportedBOM
	if err == nil {
		bom, err = cbom.InspectCycloneDXImport(doc, *source, cbom.DefaultPolicy(), *offset)
	}
	if err == nil {
		err = json.NewEncoder(stdout).Encode(struct {
			Components int               `json:"components"`
			Findings   int               `json:"findings"`
			Review     cbom.ImportReview `json:"review"`
		}{bom.Components, len(bom.Findings), bom.Review})
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}
