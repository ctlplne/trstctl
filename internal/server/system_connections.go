// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"os"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// SignerPeerFiles are the public certificate files of a signer that is reached over a
// network: the one this control plane presents and the CA it accepts the signer from.
type SignerPeerFiles struct {
	CertFile   string
	PeerCAFile string
}

func signerPeerFiles(cfg config.Signer) SignerPeerFiles {
	if cfg.Mode != config.SignerExternal || !cfg.MTLSEnabled() {
		return SignerPeerFiles{}
	}
	return SignerPeerFiles{CertFile: cfg.MTLSCertFile, PeerCAFile: cfg.MTLSPeerCAFile}
}

// servingWith keeps the certificate the console and API listener presents, so the system
// readout shows what a browser gets and not what a file on disk says.
func (s *Server) servingWith(sc *mtls.ServerCert) { s.serving.Store(sc) }

// connections says how the three control-plane connections are protected and when their
// certificates end. It reports no address and no file name.
func (s *Server) connections() []api.SystemConnection {
	return []api.SystemConnection{s.apiConnection(), s.agentConnection(), s.signerConnection()}
}

func (s *Server) apiConnection() api.SystemConnection {
	out := api.SystemConnection{Name: api.ConnectionAPI, Protection: api.ProtectionTLS}
	switch s.serverTLS.Mode {
	case config.TLSDisabled:
		out.Protection = api.ProtectionNone
		return out
	case config.TLSFile:
		out.CertificateSource = api.CertificateFromFiles
	default:
		out.CertificateSource = api.CertificateBuiltIn
	}
	out.MinimumVersion = "1.3"
	if s.serverTLS.AllowsTLS12() {
		out.MinimumVersion = "1.2"
	}
	if sc := s.serving.Load(); sc != nil {
		if info, err := certinfo.InspectDER(sc.Presented()); err == nil {
			out.Issuer, out.CertificateExpiresAt = info.Issuer, expiry(info.NotAfter)
		}
	}
	return out
}

func (s *Server) agentConnection() api.SystemConnection {
	out := api.SystemConnection{Name: api.ConnectionAgents, Protection: api.ProtectionOff}
	if !s.AgentChannelServed() {
		return out
	}
	out.Protection = api.ProtectionMutualTLS
	if cert := s.agentServing.Load(); cert != nil {
		out.CertificateExpiresAt = expiry(cert.NotAfter())
	}
	if info, err := certinfo.Inspect(s.AgentCACertPEM()); err == nil {
		out.Issuer, out.IssuerExpiresAt = info.Subject, expiry(info.NotAfter)
	}
	return out
}

func (s *Server) signerConnection() api.SystemConnection {
	out := api.SystemConnection{Name: api.ConnectionSigner, Protection: api.ProtectionLocalSocket}
	switch {
	case s.signerMode() == "none":
		out.Protection = api.ProtectionOff
	case s.signerPeer.CertFile != "":
		out.Protection = api.ProtectionMutualTLS
		out.CertificateExpiresAt, _ = certificateFileEnd(s.signerPeer.CertFile)
		out.IssuerExpiresAt, out.Issuer = certificateFileEnd(s.signerPeer.PeerCAFile)
	}
	return out
}

// certificateFileEnd is when the first certificate of a public PEM file ends, and its
// subject. A file that cannot be read leaves both unknown.
func certificateFileEnd(path string) (*time.Time, string) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator-configured path of a public certificate (CWE-22)
	if err != nil {
		return nil, ""
	}
	info, err := certinfo.Inspect(raw)
	if err != nil {
		return nil, ""
	}
	return expiry(info.NotAfter), info.Subject
}

func expiry(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	at = at.UTC()
	return &at
}
