// SPDX-License-Identifier: BUSL-1.1

//go:build trstctl_agent_hsm && !trstctl_core

package main

import (
	"trstctl.com/trstctl/ee/agenthsm"
	"trstctl.com/trstctl/internal/crypto"
)

// The trstctl-agent-pkcs11 image is the one build with this file: it alone may
// keep an offline site's CA key in an HSM.

func openHSMEdgeCAKeyProvider(opts edgeCAOptions, pin []byte) (crypto.EdgeCAKeyProvider, func() error, error) {
	return agenthsm.OpenEdgeCAKeyProvider(edgeHSMToken(opts, pin))
}

func readHSMEdgeTokenAttestation(opts edgeCAOptions, pin []byte, labels []string, csrDER []byte) ([][]byte, error) {
	return agenthsm.ReadAttestation(edgeHSMToken(opts, pin), labels, csrDER)
}

func edgeHSMToken(opts edgeCAOptions, pin []byte) agenthsm.Token {
	return agenthsm.Token{ModulePath: opts.pkcs11Module, TokenLabel: opts.pkcs11Token, KeyLabelPrefix: opts.pkcs11KeyLabelPrefix, UserPIN: pin}
}
