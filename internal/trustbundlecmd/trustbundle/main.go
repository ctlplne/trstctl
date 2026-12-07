// SPDX-License-Identifier: BUSL-1.1

// Command trustbundle is the build-time front for internal/trustbundlecmd. Image
// builds (deploy/docker/Dockerfile*) and scripts/ci/trust-audit.sh run
// `trustbundle filter|audit|...` so a trust stage compiles only the trust
// package, not the CLI or the server. It is not a shipped program; people use
// `trstctl-cli trust-bundle`.
package main

import (
	"os"

	"trstctl.com/trstctl/internal/trustbundlecmd"
)

func main() {
	os.Exit(trustbundlecmd.Main(os.Args[1:], "trustbundle", os.Stdout, os.Stderr))
}
