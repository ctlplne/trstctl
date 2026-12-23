// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"io"

	"trstctl.com/trstctl/internal/config"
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
	public, err := publicCertificateFile(path)
	if err != nil {
		return err
	}
	_, err = stdout.Write(public)
	return err
}
