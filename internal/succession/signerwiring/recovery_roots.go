// SPDX-License-Identifier: BUSL-1.1

package signerwiring

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"trstctl.com/trstctl/internal/succession/recovery"
)

// RecoveryRootsFile is the file name, inside the signer custody directory,
// that lists the recovery trust roots this signer accepts. Each entry is the
// public `{ "ID", "PubDER" }` document the offline keygen ceremony writes; the
// file holds one or more of them, one after another or in a JSON array. The
// operator provisions it on the signer host. Nothing on the control plane can
// write it, so a control plane that names its own root in a recovery request
// is refused (C0514).
const RecoveryRootsFile = "pcas-recovery-roots.json"

// maxRecoveryRoots bounds the pinned list; maxRecoveryRootsBytes bounds the file.
const (
	maxRecoveryRoots      = 256
	maxRecoveryRootsBytes = 1 << 20
)

// ErrRecoveryRootNotPinned is returned when a recovery request names a trust
// root the signer's operator did not pin.
var ErrRecoveryRootNotPinned = errors.New("pcas recovery: the request's trust root is not pinned in the signer custody directory")

// LoadRecoveryRoots reads the pinned recovery roots from dir. An unset
// directory or an absent file yields no roots, which refuses every recovery
// mint. A present file that does not parse is an error.
func LoadRecoveryRoots(dir string) ([][]byte, error) {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil, nil
	}
	// Through a directory handle, so a symlink in dir cannot redirect the read.
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pcas recovery: open signer custody dir: %w", err)
	}
	defer func() { _ = root.Close() }()
	file, err := root.Open(RecoveryRootsFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("pcas recovery: read pinned roots: %w", err)
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxRecoveryRootsBytes+1))
	if err != nil {
		return nil, fmt.Errorf("pcas recovery: read pinned roots: %w", err)
	}
	if len(raw) > maxRecoveryRootsBytes {
		return nil, errors.New("pcas recovery: the pinned roots file is too large")
	}
	return parseRecoveryRoots(raw)
}

// parseRecoveryRoots accepts keygen documents one after another, or arrays of them.
func parseRecoveryRoots(raw []byte) ([][]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var roots [][]byte
	add := func(entry recovery.Approver) error {
		if len(entry.PubDER) == 0 {
			return errors.New("pcas recovery: a pinned root has no PubDER")
		}
		if len(roots) >= maxRecoveryRoots {
			return errors.New("pcas recovery: too many pinned roots")
		}
		roots = append(roots, entry.PubDER)
		return nil
	}
	for {
		var value json.RawMessage
		if err := dec.Decode(&value); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, fmt.Errorf("pcas recovery: the pinned roots file does not parse: %w", err)
		}
		trimmed := bytes.TrimSpace(value)
		if len(trimmed) > 0 && trimmed[0] == '[' {
			var entries []recovery.Approver
			if err := json.Unmarshal(trimmed, &entries); err != nil {
				return nil, fmt.Errorf("pcas recovery: the pinned roots file does not parse: %w", err)
			}
			for _, entry := range entries {
				if err := add(entry); err != nil {
					return nil, err
				}
			}
			continue
		}
		var entry recovery.Approver
		if err := json.Unmarshal(trimmed, &entry); err != nil {
			return nil, fmt.Errorf("pcas recovery: the pinned roots file does not parse: %w", err)
		}
		if err := add(entry); err != nil {
			return nil, err
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("pcas recovery: the pinned roots file holds no root")
	}
	return roots, nil
}

// pinnedRecoveryRoot reports whether the signer's operator pinned root. The
// list is read on each mint, so a root added after a policy replacement takes
// effect without a signer restart.
func (p *ProductionMinter) pinnedRecoveryRoot(root []byte) error {
	if p.recoveryRoots == nil {
		return ErrRecoveryRootNotPinned
	}
	pinned, err := p.recoveryRoots()
	if err != nil {
		return err
	}
	for _, candidate := range pinned {
		if len(root) != 0 && bytes.Equal(candidate, root) {
			return nil
		}
	}
	return ErrRecoveryRootNotPinned
}
