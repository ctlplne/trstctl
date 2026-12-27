// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_agent_hsm || trstctl_core

package main

import (
	"errors"

	"trstctl.com/trstctl/internal/crypto"
)

// errEdgeHSMNotInThisAgent refuses an HSM-held edge CA key in every agent but
// the official trstctl-agent-pkcs11 image.
var errEdgeHSMNotInThisAgent = errors.New("keeping the edge CA key in an HSM needs an Enterprise license and the trstctl-agent-pkcs11 image; this agent cannot do it. Use --edge-key-provider tpm2 or software")

func openHSMEdgeCAKeyProvider(edgeCAOptions, []byte) (crypto.EdgeCAKeyProvider, func() error, error) {
	return nil, nil, errEdgeHSMNotInThisAgent
}

func readHSMEdgeTokenAttestation(edgeCAOptions, []byte, []string, []byte) ([][]byte, error) {
	return nil, errEdgeHSMNotInThisAgent
}
