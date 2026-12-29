// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/tlsprobe"
)

// runServerCertificate gives a local operator the public TLS trust document,
// including during first boot while signer trust is still pending. It prints what the
// listener presents, so the document is never one that no listener uses. A listener that
// is not up yet is an error to try again, not a certificate to guess.
func runServerCertificate(args []string, getenv func(string) string, stdout io.Writer) error {
	if len(args) != 0 {
		return errors.New("usage: trstctl server-certificate")
	}
	cfg, err := config.Load(getenv)
	if err != nil {
		return err
	}
	var public []byte
	switch cfg.Server.TLS.Mode {
	case config.TLSInternal:
		public, err = servedCertificate(cfg.Server.Addr)
	case config.TLSFile:
		public, err = publicCertificateFile(cfg.Server.TLS.CertFile)
	default:
		return errors.New("server-certificate needs an HTTPS listener")
	}
	if err != nil {
		return err
	}
	_, err = stdout.Write(public)
	return err
}

// servedCertificate reads the built-in certificate from the local listener. The published
// file can lag behind it during a start, when the certificate is renewed. The probe only
// reads what the listener presents and sends nothing.
func servedCertificate(addr string) ([]byte, error) {
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	probed, err := tlsprobe.Probe(context.Background(), addr, tlsprobe.WithTimeout(3*time.Second))
	if err == nil && len(probed.PeerCertificates) == 0 {
		err = errors.New("the listener presented no certificate")
	}
	if err != nil {
		return nil, fmt.Errorf("the control plane is not serving HTTPS yet, so there is no certificate to print: wait until it is ready and run this again (%w)", err)
	}
	return certinfo.NormalizePublicCertificatePEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: probed.PeerCertificates[0]}))
}
