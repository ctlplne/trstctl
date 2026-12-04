// SPDX-License-Identifier: BUSL-1.1

// Command pluginstatement writes the statement a publisher signs for a plugin
// module or its manifest (C0444). Signing bare module bytes is refused by the
// host; sign this output instead:
//
//	go run ./tools/pluginstatement -kind connector -name partner-lb -version 1.2.0 -wasm partner-lb.wasm > partner-lb.statement
//	openssl pkeyutl -sign -rawin -inkey plugin-signing.key -in partner-lb.statement -out partner-lb.wasm.sig
//
// With -manifest the statement is the manifest's (a different context, plus the
// manifest's SHA-256), and the version is read from the manifest unless given.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/pluginhost"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "pluginstatement:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pluginstatement", flag.ContinueOnError)
	kind := fs.String("kind", pluginhost.KindConnector, "module role: connector, ca or dns")
	name := fs.String("name", "", "module name (the .wasm filename without the extension)")
	version := fs.String("version", "", "module version, MAJOR.MINOR.PATCH")
	wasmPath := fs.String("wasm", "", "path to the .wasm module")
	manifestPath := fs.String("manifest", "", "path to the manifest: write the manifest statement instead")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wasmPath == "" {
		return fmt.Errorf("-wasm is required")
	}
	wasm, err := os.ReadFile(*wasmPath) // #nosec G304 -- operator-supplied artifact path for a local signing tool (CWE-22)
	if err != nil {
		return err
	}
	var manifest []byte
	if *manifestPath != "" {
		if manifest, err = os.ReadFile(*manifestPath); err != nil { // #nosec G304 -- operator-supplied artifact path (CWE-22)
			return err
		}
		if *version == "" {
			var m struct {
				Version string `json:"version"`
			}
			if err := json.Unmarshal(manifest, &m); err != nil {
				return fmt.Errorf("manifest: %w", err)
			}
			*version = m.Version
		}
	}
	id := pluginhost.ModuleID{Kind: *kind, Name: *name, Version: *version}
	if err := id.Validate(); err != nil {
		return err
	}
	statement := pluginhost.ModuleStatement(id, wasm)
	if manifest != nil {
		statement = pluginhost.ManifestStatement(id, wasm, manifest)
	}
	_, err = out.Write(statement)
	return err
}
