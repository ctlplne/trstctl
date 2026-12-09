// SPDX-License-Identifier: BUSL-1.1

package serving

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/crypto/kek"
	"trstctl.com/trstctl/internal/crypto/seal"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/server"
	"trstctl.com/trstctl/internal/store"
)

// LocalSource owns the installation keys and custody directory used by each
// reopen of a package's real JetStream source. Register the package's shipped
// event policies before opening it, just as the control-plane binary does.
type LocalSource struct {
	// DuplicateWindow can shorten broker deduplication for crash recovery tests.
	DuplicateWindow time.Duration
	// AuditRetentionFloor sets the operator's retention in this installation.
	// A zero duration uses the ordinary deployment default.
	AuditRetentionFloor time.Duration

	store      *store.Store
	config     config.Config
	deployment *seal.LocalKEK
	audit      *jose.SigningKey
}

func NewLocalSource(t testing.TB, st *store.Store, nats config.NATS) *LocalSource {
	t.Helper()
	root := t.TempDir()
	deployment, err := kek.LoadOrCreate(filepath.Join(root, "deployment.kek"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(deployment.Destroy)
	evidence, err := crypto.GenerateLockedKey(crypto.RSA2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(evidence.Destroy)
	audit, err := jose.NewDigestSigningKey("test-source-audit", evidence)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{NATS: nats}
	cfg.Privacy.EventProtection.KeyDirectory = filepath.Join(root, "event-custody")
	if err := os.Mkdir(cfg.Privacy.EventProtection.KeyDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	return &LocalSource{store: st, config: cfg, deployment: deployment, audit: audit}
}

// WithStore retains the source files and keys when a restarted service opens
// new connections to the same test database.
func (s LocalSource) WithStore(st *store.Store) *LocalSource {
	s.store = st
	return &s
}

// Open begins a source lifetime. Close it before opening another against the
// same directories. Test cleanup also closes the most recent lifetime.
func (s *LocalSource) Open(t testing.TB, options ...projections.Option) (*events.Log, func()) {
	t.Helper()
	d := server.Deps{Store: s.store, LicensedProjectionOptions: options}
	closeSource := s.OpenForServer(t, &d)
	return d.Log, closeSource
}

// OpenForServer gives Build the same protected history reader and admission
// projector that own its log.
func (s *LocalSource) OpenForServer(t testing.TB, d *server.Deps) func() {
	t.Helper()
	if d.Store != s.store || d.AuditSigningKey != nil {
		t.Fatal("local source requires its own database and audit key")
	}
	d.AuditSigningKey = s.audit
	cfg := s.config
	if s.AuditRetentionFloor > 0 {
		cfg.Privacy.EventProtection.AuditRetentionFloor = s.AuditRetentionFloor.String()
	}
	closeSource, err := d.OpenLocalProjectionSource(t.Context(), &cfg, s.deployment, s.DuplicateWindow)
	if err != nil {
		t.Fatal(err)
	}
	closeOnce := sync.OnceFunc(func() {
		if err := closeSource(); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(closeOnce)
	return closeOnce
}
