// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"io"
	"os"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// runServerCertificate gives a local operator the public TLS trust document,
// including during first boot while signer trust is still pending.
func runServerCertificate(args []string, getenv func(string) string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: trstctl server-certificate")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	path := cfg.Server.TLS.CertFile
	switch cfg.Server.TLS.Mode {
	case config.TLSInternal:
		path = cfg.Server.TLS.InternalTrustFile
	case config.TLSFile:
	default:
		return errors.New("server-certificate needs an HTTPS listener")
	}
	f, err := os.Open(path) // #nosec G304 -- configured public listener certificate, parsed before export (CWE-22)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	raw, err := secret.ReadBounded(f, certinfo.MaxPublicCertificatePEMBytes+1)
	if err != nil {
		return err
	}
	defer secret.Wipe(raw)
	public, err := certinfo.NormalizePublicCertificatePEM(raw)
	if err != nil {
		return err
	}
	_, err = stdout.Write(public)
	return err
}
