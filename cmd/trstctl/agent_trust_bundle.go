// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/server"
)

// runAgentTrustBundle prints the certificates an agent must trust to enroll and to stay
// connected: the CA of the agent channel and, with the built-in HTTPS certificate, that
// certificate. The files are in the control plane's data directory, and its container has
// no shell to read them with.
func runAgentTrustBundle(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: trstctl agent-trust-bundle")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	if !cfg.AgentChannel.Enabled {
		return errors.New("agent-trust-bundle: the agent channel is off in the settings this command read from this shell's environment " +
			"(agent_channel.enabled). Give it the settings the server runs with: export the server's environment file, or set " +
			"TRSTCTL_CONFIG_FILE to the server's configuration file, then run it again; inside the container the settings are already there")
	}
	bundle, err := publicCertificateFile(server.AgentCACertFile(cfg))
	if err != nil {
		return fmt.Errorf("agent-trust-bundle: the agent channel's CA certificate: %w", err)
	}
	if cfg.Server.TLS.Mode == config.TLSInternal {
		built, err := publicCertificateFile(cfg.Server.TLS.InternalTrustFile)
		if err != nil {
			return fmt.Errorf("agent-trust-bundle: the built-in HTTPS certificate: %w", err)
		}
		bundle = append(bundle, built...)
	} else {
		_, _ = fmt.Fprintf(stderr, "Append the CA certificate that issued %s: an agent enrolls over HTTPS and trusts only this bundle.\n", cfg.Server.TLS.CertFile)
	}
	_, err = stdout.Write(bundle)
	return err
}

// publicCertificateFile reads PEM certificates and refuses a file that holds anything else.
func publicCertificateFile(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a configured public certificate, parsed before export (CWE-22)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := secret.ReadBounded(f, certinfo.MaxPublicCertificatePEMBytes+1)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(raw)
	return certinfo.NormalizePublicCertificatePEM(raw)
}
