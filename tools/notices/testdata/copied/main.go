// SPDX-License-Identifier: BUSL-1.1

// Command copied is built by the notices test: it holds copied code.
package main

import (
	"fmt"

	"trstctl.com/trstctl/internal/crypto/samlsp"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
)

func main() {
	fmt.Println(new(workloadpb.X509SVIDRequest).String())
	fmt.Println(samlsp.ValidResponseBinding(""))
}
