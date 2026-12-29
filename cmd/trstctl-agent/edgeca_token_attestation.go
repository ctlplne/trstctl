// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"encoding/pem"
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// readEdgeTokenAttestation reads the token's own attestation of the edge key
// (A175) through the certificate objects the operator names. It is a test seam.
var readEdgeTokenAttestation = func(opts edgeCAOptions, csrDER []byte) ([][]byte, error) {
	labels := splitEdgeLabels(opts.pkcs11AttestationLabels)
	if len(labels) == 0 {
		return nil, nil
	}
	pin, err := readEdgeSecretFile(opts.pkcs11PINFile, true)
	if err != nil {
		return nil, fmt.Errorf("read PKCS#11 user PIN: %w", err)
	}
	defer secret.Wipe(pin)
	return readHSMEdgeTokenAttestation(opts, pin, labels, csrDER)
}

func splitEdgeLabels(raw string) []string {
	var out []string
	for _, label := range strings.Split(raw, ",") {
		if label = strings.TrimSpace(label); label != "" {
			out = append(out, label)
		}
	}
	return out
}

// writeEdgeTokenAttestation writes the chain as PEM, leaf first.
func writeEdgeTokenAttestation(path string, chain [][]byte) error {
	var out []byte
	for _, der := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return writeEdgePrivateFile(path, out)
}
