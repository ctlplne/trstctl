// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pqc"
)

// issuanceBodyFromCSR sends only an authenticated public PKCS#10 request.
// Check before constructing any HTTP body so a mistaken key path stays local.
func issuanceBodyFromCSR(path string, stdin io.Reader) ([]byte, error) {
	reader := stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- operator chooses their local CSR path (CWE-22)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		reader = f
	}
	if reader == nil {
		return nil, fmt.Errorf("--csr - needs a public request on stdin")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, (64<<10)+1))
	defer secret.Wipe(raw)
	if err != nil {
		return nil, err
	}
	_, _, err = crypto.ParsePublicCSRPEMWithInspector(raw, func(der []byte) (crypto.CSRInfo, error) {
		if info, recognized, err := pqc.ParseOpaqueSubjectCSR(der); recognized || err != nil {
			return info, err
		}
		return crypto.InspectCSR(der)
	})
	if err != nil {
		return nil, fmt.Errorf("--csr needs one signed public certificate request of at most 64 KiB")
	}
	return json.Marshal(map[string]string{"to": "issued", "subject_csr_pem": string(raw)})
}
