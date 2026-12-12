// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"trstctl.com/trstctl/internal/cbom"
	"trstctl.com/trstctl/internal/cbom/sourcescan"
)

func traceApplicationUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "Usage: trstctl-cli cbom trace-application --catalog services.json --source-report code.cdx.json --build build.json --runtime runtime.json [--check]")
	_, _ = fmt.Fprintln(w, "Write the service list with one service's evidence to stdout. Keep the original four files. With --check, supply the saved list and compare it to the other three original files offline.")
	_, _ = fmt.Fprintln(w, "Matching files do not prove execution or producer identity. Use independently trusted records and verify-application for signed listener readings.")
	_, _ = fmt.Fprintln(w, "Example: trstctl-cli cbom trace-application --catalog services.json --source-report code.cdx.json --build build.json --runtime runtime.json > reviewed.json")
}

func runTraceApplication(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cbom trace-application", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catalog := fs.String("catalog", "", "original service list or saved review")
	source := fs.String("source-report", "", "unmodified scan-source report")
	build := fs.String("build", "", "build record")
	runtime := fs.String("runtime", "", "runtime observations")
	check := fs.Bool("check", false, "compare against existing evidence")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *catalog == "" || *source == "" || *build == "" || *runtime == "" {
		traceApplicationUsage(stderr)
		return 2
	}
	fail := func(err error) int { _, _ = fmt.Fprintf(stderr, "error: %v\n", err); return 1 }
	var data [4][]byte
	for i, path := range []string{*catalog, *source, *build, *runtime} {
		raw, err := readCBOMVerifyFile(path)
		if err != nil {
			return fail(err)
		}
		data[i] = raw
	}
	var cat cbom.ApplicationCatalog
	if err := cbom.DecodeApplicationCatalog(data[0], &cat); err != nil {
		return fail(err)
	}
	evidence, err := sourcescan.ReadSourceEvidence(data[1])
	if err != nil {
		return fail(err)
	}
	result, err := cat.WithTrace(evidence, data[2], data[3], *check)
	if err != nil {
		return fail(err)
	}
	if *check {
		_, err = fmt.Fprintln(stdout, "Source, build and runtime records match the saved service list. Producer identity and actual execution require independent evidence.")
	} else {
		var out []byte
		out, err = json.Marshal(result)
		if err == nil {
			if len(out)+1 > 1<<20 {
				return fail(fmt.Errorf("the catalog exceeds the 1 MiB review limit, reduce the evidence scope"))
			}
			_, err = stdout.Write(append(out, '\n'))
		}
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
