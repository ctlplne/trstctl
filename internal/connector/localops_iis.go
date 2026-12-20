// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"bytes"
	"fmt"
)

// The host's fixed script writes a marker before each step. Keep only a
// known phase name, never a path, error line or other process output. This
// hint cannot authorize an action or prove that the certificate was imported.
func iisImportFailure(cause error, output []byte) error {
	phase := "startup"
	for line := range bytes.SplitSeq(output, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if marker, ok := bytes.CutPrefix(line, []byte("trstctl-iis:")); ok {
			for _, known := range []string{"input", "module", "staging", "encoding", "import", "cleanup"} {
				if bytes.Equal(marker, []byte(known)) {
					phase = known
					break
				}
			}
		}
	}
	return fmt.Errorf("%w (IIS import phase %s)", cause, phase)
}
