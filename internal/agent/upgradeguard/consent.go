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

// ReadConsent reads the consent file. A missing file is no consent.
func ReadConsent(path string) (Consent, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Consent{}, nil
	}
	if err != nil {
		return Consent{}, err
	}
	if !info.Mode().IsRegular() {
		return Consent{}, fmt.Errorf("%s is not a regular file", path)
	}
	if err := ownedByAdministrator(path, info); err != nil {
		return Consent{}, fmt.Errorf("%s is not used: %w", path, err)
	}
	f, err := openRegular(path)
	if err != nil {
		return Consent{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxDocumentBytes))
	if err != nil {
		return Consent{}, err
	}
	var out Consent
	lines := bufio.NewScanner(bytes.NewReader(raw))
	for lines.Scan() {
		key, value, found := strings.Cut(strings.TrimSpace(lines.Text()), "=")
		if !found || strings.HasPrefix(key, "#") {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allow":
			out.Allow = strings.EqualFold(value, "yes") || value == "1"
		case "publisher_key_file":
			out.PublisherKeyFile = value
		}
	}
	return out, lines.Err()
}

// Write stores the consent.
func (c Consent) Write(path string) error {
	allow := "no"
	if c.Allow {
		allow = "yes"
	}
	text := "# Permission to replace the trstctl agent with a signed release.\n" +
		"# Change it with: trstctl-agent upgrade-setup\nallow=" + allow + "\n"
	if c.PublisherKeyFile != "" {
		text += "publisher_key_file=" + c.PublisherKeyFile + "\n"
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- the agent's own account reads it (CWE-276)
		return err
	}
	return writeAtomic(path, 0o644, func(w io.Writer) error { _, err := io.WriteString(w, text); return err })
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
	if err := checkKeyFile(c.PublisherKeyFile); err != nil {
		return nil, fmt.Errorf("publisher key: %w", err)
	}
	raw, err := os.ReadFile(c.PublisherKeyFile) // #nosec G304 -- named in the administrator's consent file (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("publisher key: %w", err)
	}
	key, err := fleet.ParsePublisherKey(raw)
	if err != nil {
		return nil, fmt.Errorf("publisher key %s: %w", c.PublisherKeyFile, err)
	}
	return [][]byte{key}, nil
}
