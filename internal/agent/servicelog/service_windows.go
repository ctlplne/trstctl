// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package servicelog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"

	"trstctl.com/trstctl/internal/crypto/secretfile"
)

const sourceKey = `SYSTEM\CurrentControlSet\Services\EventLog\Application\` + Source

// Open opens the service's log: %ProgramData%\trstctl\logs\agent.log, which
// Local System and Administrators read. An account that cannot write there, as
// a service account without administrator rights cannot once the folder is
// closed, keeps it in the folder "logs" beside its identity key.
func Open(keyPath string) (*File, error) {
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = `C:\ProgramData`
	}
	f, first := openPrivate(filepath.Join(programData, "trstctl", "logs", "agent.log"))
	if first == nil {
		return f, nil
	}
	key, err := filepath.Abs(keyPath)
	if err != nil {
		return nil, errors.Join(first, err)
	}
	f, err = openPrivate(filepath.Join(filepath.Dir(key), "logs", "agent.log"))
	if err != nil {
		return nil, errors.Join(first, err)
	}
	return f, nil
}

// openPrivate refuses a folder or file that another account made: ProgramData
// lets every account create folders, and one of them could otherwise steer
// what a service writes.
func openPrivate(path string) (*File, error) {
	dir := filepath.Dir(path)
	// The folder above is checked before anything is made inside it: a link
	// there would take what a service makes to a place that another chose.
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil { // #nosec G703 -- below ProgramData or beside the agent's key; its owner is checked next (CWE-22)
		return nil, err
	}
	if err := ours(filepath.Dir(dir), true); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) { // #nosec G703 -- a fixed name below the folder just checked (CWE-22)
		return nil, err
	}
	if err := ours(dir, true); err != nil {
		return nil, err
	}
	if err := secretfile.SecurePrivateDirectory(dir); err != nil {
		return nil, err
	}
	for _, file := range []string{path, path + ".1"} {
		if err := ours(file, false); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return OpenFile(path, DefaultMaxBytes)
}

func ours(path string, folder bool) error {
	info, err := os.Lstat(path) // #nosec G703 -- this check is what refuses a link or another account's path (CWE-22)
	if err != nil {
		return err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || info.IsDir() != folder {
		return fmt.Errorf("%s is a link or not what its name says", path)
	}
	return secretfile.OwnedByTrustedAccount(path)
}

// RegisterSource makes the event log show the agent's events as they are
// written. It needs administrator rights; a source that is there stays.
func RegisterSource() error {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, sourceKey, registry.QUERY_VALUE)
	if err == nil {
		return key.Close()
	}
	return eventlog.InstallAsEventCreate(Source, eventlog.Error|eventlog.Warning|eventlog.Info)
}

// UnregisterSource removes the registration. The log file stays.
func UnregisterSource() error {
	if err := eventlog.Remove(Source); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// Report writes one event. An event log that does not take it changes nothing
// about what the agent does.
func Report(e Event) {
	l, err := eventlog.Open(Source)
	if err != nil {
		return
	}
	defer func() { _ = l.Close() }()
	switch e.Level {
	case Error:
		_ = l.Error(e.ID, e.Text)
	case Warning:
		_ = l.Warning(e.ID, e.Text)
	default:
		_ = l.Info(e.ID, e.Text)
	}
}
