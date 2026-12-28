// SPDX-License-Identifier: BUSL-1.1

package upgradeguard

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// Consent is the machine owner's permission to replace the agent's program.
// It is a small file that only an administrator can write, so that neither the
// control plane nor the agent's own account can grant it.
type Consent struct {
	Allow bool
	// PublisherKeyFile names the public key of another publisher than the
	// official one, for builds that the owner makes themselves.
	PublisherKeyFile string
}

// DefaultConsentFile is where the installers put the consent.
func DefaultConsentFile() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(programData(), "trstctl", "upgrade.conf")
	}
	return "/etc/trstctl-agent/upgrade.conf"
}

func programData() string {
	if dir := os.Getenv("ProgramData"); dir != "" {
		return dir
	}
	return `C:\ProgramData`
}

// ReadConsent reads the consent file. A missing file is no consent. A "no"
// anywhere in the file wins over a "yes": an installer that adds its own line
// does not take a withdrawn consent back.
func ReadConsent(path string) (Consent, error) {
	raw, err := readAdministratorFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Consent{}, nil
	}
	if err != nil {
		return Consent{}, err
	}
	var out Consent
	refused := false
	lines := bufio.NewScanner(bytes.NewReader(raw))
	for lines.Scan() {
		key, value, found := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		if !found || strings.HasPrefix(key, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allow":
			if strings.EqualFold(value, "yes") || value == "1" {
				out.Allow = true
			} else {
				refused = true
			}
		case "publisher_key_file":
			out.PublisherKeyFile = value
		}
	}
	out.Allow = out.Allow && !refused
	return out, lines.Err()
}

// readAdministratorFile reads a file that only an administrator may change. It
// is opened once, without following a link, and judged and read through that
// handle, so that nobody can show one file and have another read.
func readAdministratorFile(path string) ([]byte, error) {
	f, err := openAdministratorFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxDocumentBytes))
}

// openAdministratorFile opens path and refuses it when another account than an
// administrator could have written it, or could put another file in its place.
func openAdministratorFile(path string) (*os.File, error) {
	folder, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	resolved := filepath.Join(folder, filepath.Base(path))
	info, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if err := secretfile.ValidateFolders(resolved); err != nil {
		return nil, fmt.Errorf("%s is not used, because another account can change a folder above it; move it to a folder of the administrator: %w", path, err)
	}
	f, err := openRegular(resolved)
	if err != nil {
		return nil, err
	}
	if err := ownedByAdministrator(f, path); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not used: %w", path, err)
	}
	return f, nil
}

// Write stores the consent. The section is the one that the Windows installer
// writes to: it adds no line of its own where this one stands.
func (c Consent) Write(path string) error {
	allow := "no"
	if c.Allow {
		allow = "yes"
	}
	text := "# Permission to replace the trstctl agent with a signed release.\n" +
		"# Change it with: trstctl-agent upgrade-setup\n[upgrade]\nallow=" + allow + "\n"
	if c.PublisherKeyFile != "" {
		text += "publisher_key_file=" + c.PublisherKeyFile + "\n"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the agent's own account reads it (CWE-276)
		return err
	}
	if err := writeAtomic(path, 0o644, func(w io.Writer) error { _, err := io.WriteString(w, text); return err }); err != nil {
		return err
	}
	return shareWithServices(path)
}

// CheckKeyForService refuses, at setup, a publisher key that the agent's
// service would refuse later.
func (c Consent) CheckKeyForService() error {
	if c.PublisherKeyFile == "" {
		return nil
	}
	if err := checkKeyFileForService(c.PublisherKeyFile); err != nil {
		return fmt.Errorf("publisher key: %w", err)
	}
	return nil
}

// Keys returns the publisher keys that this machine trusts: the one the owner
// named, and otherwise the official release keys of this build.
func (c Consent) Keys() ([][]byte, error) {
	if c.PublisherKeyFile == "" {
		if keys := fleet.OfficialPublisherKeys(); len(keys) > 0 {
			return keys, nil
		}
		return nil, fleet.ErrNoPublisherKey
	}
	// Whoever can write this file chooses what may replace the agent.
	raw, err := readAdministratorFile(c.PublisherKeyFile)
	if err != nil {
		return nil, fmt.Errorf("publisher key: %w", err)
	}
	key, err := fleet.ParsePublisherKey(raw)
	if err != nil {
		return nil, fmt.Errorf("publisher key %s: %w", c.PublisherKeyFile, err)
	}
	return [][]byte{key}, nil
}
