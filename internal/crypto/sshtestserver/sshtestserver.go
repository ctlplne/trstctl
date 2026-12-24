// SPDX-License-Identifier: BUSL-1.1

// Package sshtestserver starts a minimal in-process SSH server with a fresh
// ed25519 host key, for tests that need a real SSH endpoint to probe. It lives
// in the crypto boundary (it generates a key with crypto/ed25519), so packages
// outside the boundary can exercise SSH discovery end to end without importing
// crypto themselves — the same role the connector doubles play for HTTP targets.
package sshtestserver

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// Server is a running test SSH server.
type Server struct {
	ln           net.Listener
	fingerprint  string
	fingerprints []string
	authTried    atomic.Bool
}

// Start brings up an SSH server on a loopback port. Close it when done.
func Start() (*Server, error) { return start(false) }

// StartWithAllKeyTypes starts a server that holds an Ed25519, an ECDSA P-256 and an RSA host key.
func StartWithAllKeyTypes() (*Server, error) { return start(true) }

func start(allTypes bool) (*Server, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	signers := []ssh.Signer{signer}
	if allTypes {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, err
		}
		for _, key := range []any{ecKey, rsaKey} {
			extra, err := ssh.NewSignerFromKey(key)
			if err != nil {
				return nil, err
			}
			signers = append(signers, extra)
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{ln: ln, fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	for _, sg := range signers {
		s.fingerprints = append(s.fingerprints, ssh.FingerprintSHA256(sg.PublicKey()))
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			s.authTried.Store(true)
			return nil, errors.New("denied")
		},
	}
	for _, sg := range signers {
		cfg.AddHostKey(sg)
	}
	go s.accept(cfg)
	return s, nil
}

func (s *Server) accept(cfg *ssh.ServerConfig) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				return // a non-invasive probe aborts before auth; expected
			}
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				_ = nc.Reject(ssh.Prohibited, "test server")
			}
			_ = sc.Close()
		}(conn)
	}
}

// Addr is the server's host:port.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// FingerprintSHA256 is the host key's OpenSSH fingerprint.
func (s *Server) FingerprintSHA256() string { return s.fingerprint }

// Fingerprints are the fingerprints of every host key the server holds.
func (s *Server) Fingerprints() []string { return s.fingerprints }

// AuthAttempted reports whether any client tried to authenticate — false after a
// non-invasive probe.
func (s *Server) AuthAttempted() bool { return s.authTried.Load() }

// Close stops the server.
func (s *Server) Close() { _ = s.ln.Close() }
