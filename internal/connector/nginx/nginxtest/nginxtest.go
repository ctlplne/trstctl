// SPDX-License-Identifier: BUSL-1.1

// Package nginxtest models NGINX file activation for connector tests.
// It checks software key pairs and models a fresh load after file replacement.
// It does not emulate TPM operations, inode caching or worker timing.
package nginxtest

import (
	"fmt"
	"path/filepath"
	"sync"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// Server is an in-process stand-in for an nginx host. It satisfies connector.Ops.
type Server struct {
	mu       sync.Mutex
	certPath string
	keyPath  string
	key      *secret.Buffer
	files    map[string][]byte
	active   []byte
	reloads  int
	reexecs  int
}

var _ connector.Ops = (*Server)(nil)

// New binds the certificate and key paths configured in NGINX.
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

// Exec checks the candidate pair before changing the active certificate.
// The re-exec branch only records which action the connector selected.
func (s *Server) Exec(name string, args []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	nginx := filepath.Base(name) == "nginx"
	validate := nginx && len(args) == 1 && args[0] == "-t"
	reload := nginx && len(args) == 2 && args[0] == "-s" && args[1] == "reload"
	reexec := name == "nginx-upgrade" && len(args) == 0
	if !validate && !reload && !reexec {
		return fmt.Errorf("nginxtest: unexpected command %q", name)
	}
	cert := s.files[s.certPath]
	if err := crypto.VerifyCertKeyMatchPEM(cert, s.files[s.keyPath]); err != nil {
		return fmt.Errorf("nginx: cannot load certificate and key: %w", err)
	}
	if validate {
		return nil
	}
	if reexec {
		s.reexecs++
	} else {
		s.reloads++
	}
	s.active = clone(cert)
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

// Send is unsupported: the nginx connector deploys over the filesystem, not the
// network.
func (s *Server) Send(target string, payload []byte) error {
	return fmt.Errorf("nginxtest: the nginx connector does not use the network")
}

// File returns the data written at path.
func (s *Server) File(path string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.files[path]
	return clone(v), ok
}

// Active returns the certificate nginx is currently serving (set by the last
// successful reload), or nil if it has never reloaded.
func (s *Server) Active() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return clone(s.active)
}

// Reexecs returns how many times nginx was re-executed (TPM-O1-L3).
func (s *Server) Reexecs() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reexecs
}

// Reloads returns how many times nginx has reloaded.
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
