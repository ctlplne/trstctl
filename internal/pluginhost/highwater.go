// SPDX-License-Identifier: BUSL-1.1

package pluginhost

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// HighWater is the control plane's operator-owned record of the newest module
// it has admitted for each role and name (C0444). A signature proves who built
// a module; it does not prove the module is the newest one, so a validly
// signed older release (a rollback to a version with a known flaw) or a second
// build under the same version number is refused here.
//
// The record is a file the operator names, outside the plugin directories, so
// dropping files into a plugin directory can never raise or lower it. It is
// written whole and renamed into place, owner-only.
type HighWater struct {
	path string
	mu   sync.Mutex
}

type highWaterEntry struct {
	Version      string `json:"version"`
	ModuleSHA256 string `json:"module_sha256"`
}

type highWaterFile struct {
	Modules map[string]highWaterEntry `json:"modules"`
}

// NewHighWater opens the record at path. An empty path is an error: a control
// plane that serves plugins must say where it remembers them (fail closed).
func NewHighWater(path string) (*HighWater, error) {
	if path == "" {
		return nil, errors.New("pluginhost: no plugin high-water file is configured; refusing to serve plugins without a rollback record (fail closed)")
	}
	return &HighWater{path: path}, nil
}

func (hw *HighWater) read() (highWaterFile, error) {
	raw, err := os.ReadFile(hw.path) // #nosec G304 -- the operator's own record (CWE-22)
	if errors.Is(err, os.ErrNotExist) {
		return highWaterFile{Modules: map[string]highWaterEntry{}}, nil
	}
	if err != nil {
		return highWaterFile{}, fmt.Errorf("pluginhost: read high-water file: %w", err)
	}
	var f highWaterFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return highWaterFile{}, fmt.Errorf("pluginhost: high-water file %s: %w", hw.path, err)
	}
	if f.Modules == nil {
		f.Modules = map[string]highWaterEntry{}
	}
	return f, nil
}

// Admit checks id and digest (lowercase hex module SHA-256) against the
// record and, when they are allowed, raises it. A lower version is a rollback;
// the same version with another digest is a second build under one number;
// both are refused and leave the record unchanged.
func (hw *HighWater) Admit(id ModuleID, moduleSHA256 string) error {
	return hw.admit(id, moduleSHA256, true)
}

// Check applies Admit's refusals without raising the record. The control
// plane checks before it instantiates a module and admits only once the
// module loaded, so a module that fails to load never raises the record.
func (hw *HighWater) Check(id ModuleID, moduleSHA256 string) error {
	return hw.admit(id, moduleSHA256, false)
}

func (hw *HighWater) admit(id ModuleID, moduleSHA256 string, raise bool) error {
	if hw == nil {
		return errors.New("pluginhost: no plugin high-water record (fail closed)")
	}
	if err := id.Validate(); err != nil {
		return err
	}
	hw.mu.Lock()
	defer hw.mu.Unlock()
	f, err := hw.read()
	if err != nil {
		return err
	}
	key := id.Kind + "/" + id.Name
	if cur, ok := f.Modules[key]; ok {
		switch c := CompareVersions(id.Version, cur.Version); {
		case c < 0:
			return fmt.Errorf("pluginhost: %s %s is older than the %s already admitted on this control plane (rollback refused)", key, id.Version, cur.Version)
		case c == 0 && cur.ModuleSHA256 != moduleSHA256:
			return fmt.Errorf("pluginhost: %s %s is a different build than the one admitted at that version (sha256:%s)", key, id.Version, cur.ModuleSHA256)
		case c == 0:
			return nil
		}
	}
	if !raise {
		return nil
	}
	f.Modules[key] = highWaterEntry{Version: id.Version, ModuleSHA256: moduleSHA256}
	return hw.write(f)
}

func (hw *HighWater) write(f highWaterFile) error {
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(hw.path), ".highwater-*")
	if err != nil {
		return fmt.Errorf("pluginhost: write high-water file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("pluginhost: write high-water file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("pluginhost: write high-water file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("pluginhost: write high-water file: %w", err)
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return fmt.Errorf("pluginhost: write high-water file: %w", err)
	}
	return os.Rename(tmp.Name(), hw.path)
}
