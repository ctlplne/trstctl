// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/signing"
)

// runSuccessorAttestationKey is the one-shot --pcas-successor-attestation-key
// mode (N0071). It opens the signer keystore, creates the signer's PCAS
// successor-attestation key inside it if the signer holds none, and writes the
// public key as PEM to out and the SHA-256 of its DER to info. The operator copies
// the PEM from the signer host and pins it on each workload agent
// (--workload-cosign-signer-attestation-key); a key served by the control plane
// would prove nothing about the signer. It starts no server and serves no socket.
func runSuccessorAttestationKey(dir, kekFile, provider, keyRef, wrapCommand string, timeout time.Duration, out, info io.Writer) error {
	if dir == "" {
		return errors.New("--keystore is required")
	}
	st, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("open existing signer keystore: %w", err)
	}
	if !st.IsDir() {
		return errors.New("--keystore must name an existing directory")
	}
	var wrapper seal.KeyWrapper
	if provider != "" || keyRef != "" || wrapCommand != "" {
		if kekFile != "" {
			return errors.New("--kek and --kms-* are mutually exclusive for signer keystore custody")
		}
		wrapper, err = externalSignerKeystoreWrapper(provider, keyRef, wrapCommand, timeout)
		if err != nil {
			return err
		}
		if err := probeKeystoreWrapper(wrapper); err != nil {
			return err
		}
	} else {
		if kekFile == "" {
			return errors.New("--kek or --kms-provider/--kms-key-ref/--kms-wrap-command is required with --keystore")
		}
		local, err := kek.Load(kekFile)
		if err != nil {
			return err
		}
		defer local.Destroy()
		wrapper = local
	}
	pub, err := signing.ProvisionPCASSuccessorAttestationKey(signing.NewKeyStore(dir, wrapper))
	if err != nil {
		return err
	}
	if _, err := out.Write(crypto.MarshalPublicKeyPEM(pub.DER)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(info, "SHA-256 of the DER public key: %s\n", crypto.SHA256Hex(pub.DER))
	return err
}
