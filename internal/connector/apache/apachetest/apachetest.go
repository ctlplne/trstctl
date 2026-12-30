// SPDX-License-Identifier: BUSL-1.1

// Package apachetest models Apache 2.4 file activation for connector tests.
// A syntax check can succeed before mod_ssl loads a broken key pair. Active
// reports the resulting listener state separately from the command exit.
package apachetest

import (
	"fmt"
	"path/filepath"
	"sync"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Server is an in-process stand-in for an Apache host. It satisfies connector.Ops.
type Server struct {
	mu       sync.Mutex
	certPath string
	keyPath  string
	key      *secret.Buffer
	files    map[string][]byte
	active   []byte
	reloads  int
}

var _ connector.Ops = (*Server)(nil)

// New binds the certificate and key paths configured in Apache.
func New(certPath, keyPath string) *Server {
	return &Server{certPath: certPath, keyPath: keyPath, files: map[string][]byte{}}
}

// WriteFile records a file written to the host.
func (s *Server) WriteFile(path string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if path != s.keyPath {
		s.files[path] = clone(data)
		return nil
	}
	var next *secret.Buffer
	if len(data) > 0 {
		var err error
		next, err = secret.NewFrom(data)
		if err != nil {
			return err
		}
	}
	s.clearKey()
	if next != nil {
		s.key = next
		s.files[path] = next.Bytes()
	}
	return nil
}

// Exec models apachectl configtest and graceful for an otherwise valid
// configuration. Apache 2.4.71 checks for nonempty files at configtest.
// A graceful signal can succeed even when mod_ssl subsequently fails.
func (s *Server) Exec(name string, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	bin := filepath.Base(name)
	if (bin != "apachectl" && bin != "apache2ctl") || len(args) != 1 || (args[0] != "configtest" && args[0] != "graceful") {
		return fmt.Errorf("apachetest: unexpected command %q", name)
	}
	cert, key := s.files[s.certPath], s.files[s.keyPath]
	if len(cert) == 0 || len(key) == 0 {
		return fmt.Errorf("apachectl: certificate or key file is missing or empty")
	}
	if args[0] == "graceful" {
		s.reloads++
		s.active = nil
		if crypto.VerifyCertKeyMatchPEM(cert, key) == nil {
			s.active = clone(cert)
		}
	}
	return nil
}

// Close clears disposable private key bytes retained by the simulated host.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearKey()
}

// clearKey runs with the server lock held.
func (s *Server) clearKey() {
	if s.key != nil {
		s.key.Destroy()
		s.key = nil
	}
	delete(s.files, s.keyPath)
}

// Send is unsupported: the apache connector deploys over the filesystem, not the
// network.
func (s *Server) Send(target string, payload []byte) error {
	return fmt.Errorf("apachetest: the apache connector does not use the network")
}

// File returns the data written at path.
func (s *Server) File(path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.files[path]
	return clone(v), ok
}

// Active returns the served certificate or nil when no listener is available.
func (s *Server) Active() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.active)
}

// Reloads counts accepted graceful signals, including failed activations.
func (s *Server) Reloads() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reloads
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
