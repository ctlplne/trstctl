// SPDX-License-Identifier: BUSL-1.1

package elasticsearch_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/elasticsearch"
)

type brokenPair struct {
	*connector.MemoryOps
	writes          int
	active, restore error
}

func (p *brokenPair) WriteFile(path string, data []byte) error {
	p.writes++
	switch p.writes {
	case 2:
		return p.active
	case 3:
		return p.restore
	}
	return p.MemoryOps.WriteFile(path, data)
}
func TestKeyWriteAndRestoreFailuresVisible(t *testing.T) {
	p := &brokenPair{MemoryOps: connector.NewMemoryOps(), active: errors.New("key write"), restore: errors.New("certificate rollback")}
	for _, path := range []string{"/es/server.crt", "/es/server.key"} {
		if err := p.MemoryOps.WriteFile(path, []byte("original")); err != nil {
			t.Fatal(err)
		}
	}
	_, err := connector.Run(context.Background(), elasticsearch.New("/es/server.crt", "/es/server.key"), p, connector.NewDeployment("es", []byte("new"), []byte("new key")))
	if !errors.Is(err, p.active) || !errors.Is(err, p.restore) || p.writes != 4 {
		t.Fatalf("writes=%d, combined result=%v", p.writes, err)
	}
}
func TestBadSecondPathNeverPublishesFirstFile(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "server.crt")
	ops, err := connector.NewLocalOps(connector.LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = connector.Run(context.Background(), elasticsearch.New(cert, filepath.Join(dir, "missing", "server.key")), ops, connector.NewDeployment("es", []byte("new"), []byte("new key")))
	if err == nil {
		t.Fatal("missing key directory accepted")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		t.Fatalf("partial deploy left %d entries, err=%v", len(entries), err)
	}
}

func TestWatchedPairStagesBeforePublishingAndLeavesNoBackups(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key")
	ops, err := connector.NewLocalOps(connector.LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	c := elasticsearch.New(cert, key)
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for _, n := range []string{"one", "two", "two", "one"} {
		dep := connector.NewDeployment("es", []byte(n+" leaf"), []byte(n+" key"))
		if _, err := connector.Run(context.Background(), c, ops, dep); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]string{"server.crt": n + " leaf", "server.key": n + " key"} {
			b, err := root.ReadFile(path)
			if err != nil || string(b) != want {
				t.Fatalf("wrong pair at %s: %v", path, err)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 2 {
			t.Fatalf("staging residue=%d, err=%v", len(entries), err)
		}
	}
}
