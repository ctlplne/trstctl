// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The files an agent installed are its own to look after. It remembers what each
// one looked like when it left it, and says when one differs: deleted, moved,
// replaced, or given to more people. A delivery of its own records the file
// again, so a renewal is never a difference. No content leaves the host.

// KindConnectorDeploy is the delivery of a certificate to a destination.
const KindConnectorDeploy = "connector.deploy"

const (
	managedFilesStateName = "managed-files.json"
	// maxManagedFiles bounds the list, and with it one report.
	maxManagedFiles = 512
	// maxManagedFileBytes bounds what is read to compare content. A certificate,
	// key or keystore is far smaller.
	maxManagedFileBytes = 8 << 20
)

// managedFile is what the agent left at one path after its last delivery there.
type managedFile struct {
	Path        string    `json:"path"`
	TargetID    string    `json:"target_id"`
	Connector   string    `json:"connector"`
	Fingerprint string    `json:"fingerprint"`
	PrivateKey  bool      `json:"private_key,omitempty"`
	SHA256      string    `json:"sha256"`
	Size        int64     `json:"size"`
	ModTime     time.Time `json:"mod_time"`
	Mode        uint32    `json:"mode"`
	UID         uint32    `json:"uid"`
	GID         uint32    `json:"gid"`
	DeliveredAt time.Time `json:"delivered_at"`
}

// ManagedFiles watches the installed files of one host agent.
type ManagedFiles struct {
	path  string
	owner *HostRollbackStore

	mu        sync.Mutex
	files     map[string]managedFile
	writing   int
	report    *transport.ManagedFilesReport
	lastShape string
	// restore is nil for the platform implementation. Tests may pin a local
	// failure before use; it runs under mu and must not re-enter this watcher.
	restore func(connector.LocalOpsConfig, string, managedFile) error
}

func newManagedFiles(owner *HostRollbackStore) *ManagedFiles {
	m := &ManagedFiles{path: filepath.Join(owner.root, managedFilesStateName), owner: owner, files: map[string]managedFile{}}
	raw, err := os.ReadFile(m.path) // #nosec G304 -- fixed name inside the agent's own state directory (CWE-22)
	var list []managedFile
	if err == nil {
		err = json.Unmarshal(raw, &list)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("trstctl-agent: the list of installed files could not be read; files are watched again after their next delivery: %v", err)
	}
	for _, file := range list {
		m.files[file.Path] = file
	}
	return m
}

// begin holds the check back while a delivery writes: a half-written set of
// files is not a difference.
func (m *ManagedFiles) begin() func() {
	m.mu.Lock()
	m.writing++
	m.mu.Unlock()
	return func() {
		m.mu.Lock()
		m.writing--
		m.mu.Unlock()
	}
}

// Record remembers what a delivery left at paths.
func (m *ManagedFiles) Record(connectorName, targetID, fingerprint string, paths []string) {
	if len(paths) == 0 || targetID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// The control plane names a delivery by this time and keeps microseconds.
	now := time.Now().UTC().Truncate(time.Microsecond)
	for _, path := range paths {
		file, data, err := readManagedFile(path)
		if err != nil {
			log.Printf("trstctl-agent: %s was installed but cannot be read back, so it is not watched: %v", path, err)
			delete(m.files, path)
			continue
		}
		file.PrivateKey = !fileaccess.Public(data)
		secret.Wipe(data)
		if _, known := m.files[path]; !known && len(m.files) >= maxManagedFiles {
			log.Printf("trstctl-agent: %s is not watched: this agent already watches %d installed files", path, maxManagedFiles)
			continue
		}
		file.TargetID, file.Connector, file.Fingerprint, file.DeliveredAt = targetID, connectorName, fingerprint, now
		m.files[path] = file
	}
	m.saveLocked()
}

// Forget stops watching the files of a destination whose certificate the agent
// removed on purpose.
func (m *ManagedFiles) Forget(targetID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for path, file := range m.files {
		if file.TargetID == targetID {
			delete(m.files, path)
		}
	}
	m.saveLocked()
}

// Release stops watching the deliveries an operator handed over. A later
// delivery to the same path is watched again.
func (m *ManagedFiles) Release(releases []transport.ManagedFileRelease) {
	if len(releases) == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, release := range releases {
		if file, ok := m.files[release.Path]; ok && file.DeliveredAt.Equal(release.DeliveredAt) {
			delete(m.files, release.Path)
			log.Printf("trstctl-agent: %s was handed over and is no longer watched", release.Path)
		}
	}
	m.saveLocked()
}

// Report is the result of the last check, or nil before the first one and while
// nothing was ever installed.
func (m *ManagedFiles) Report() *transport.ManagedFilesReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.report
}

// Run checks at once and then every interval until ctx ends, and calls changed
// when the set of differences is another one than before.
func (m *ManagedFiles) Run(ctx context.Context, interval time.Duration, changed func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if m.Check() {
			changed()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Check compares every installed file with what the agent left there, and says
// whether the differences changed.
func (m *ManagedFiles) Check() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	// Nothing is reported until something was installed, and nothing is judged
	// while a delivery writes.
	if m.writing > 0 || (len(m.files) == 0 && m.report == nil) {
		return false
	}
	report := &transport.ManagedFilesReport{Watched: len(m.files)}
	paths := make([]string, 0, len(m.files))
	for path := range m.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	shape := ""
	touched := false
	for _, path := range paths {
		file := m.files[path]
		differences, mode, seen := compareManagedFile(file)
		if len(differences) == 0 {
			if seen.Size != file.Size || !seen.ModTime.Equal(file.ModTime) {
				// Same content, only touched: remember it, so it is not hashed every time.
				file.Size, file.ModTime = seen.Size, seen.ModTime
				m.files[path], touched = file, true
			}
			continue
		}
		change := transport.ManagedFileChange{Path: path, TargetID: file.TargetID, Connector: file.Connector,
			DeliveredAt: file.DeliveredAt, Fingerprint: file.Fingerprint, PrivateKey: file.PrivateKey,
			Differences: differences, Mode: mode, CanRestore: m.owner.retains(file.Connector, file.TargetID, file.Fingerprint)}
		if slices.Contains(differences, transport.ManagedFileMode) {
			change.WantMode = file.Mode
		}
		report.Changed = append(report.Changed, change)
		encoded, _ := json.Marshal(change)
		shape += string(encoded)
	}
	if touched {
		m.saveLocked()
	}
	differs := shape != m.lastShape
	m.report, m.lastShape = report, shape
	return differs
}

func compareManagedFile(want managedFile) (differences []string, mode uint32, seen managedFile) {
	info, err := os.Lstat(want.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return []string{transport.ManagedFileMissing}, 0, seen
	case err != nil:
		return []string{transport.ManagedFileUnreadable}, 0, seen
	case !info.Mode().IsRegular():
		return []string{transport.ManagedFileType}, 0, seen
	}
	seen.Size, seen.ModTime = info.Size(), info.ModTime().UTC()
	mode = uint32(info.Mode().Perm())
	if compareModes && mode != want.Mode {
		differences = append(differences, transport.ManagedFileMode)
	}
	if uid, gid := fileOwner(info); uid != want.UID || gid != want.GID {
		differences = append(differences, transport.ManagedFileOwner)
	}
	if seen.Size != want.Size || !seen.ModTime.Equal(want.ModTime) {
		current, data, readErr := readManagedFile(want.Path)
		secret.Wipe(data)
		switch {
		case readErr != nil:
			differences = append(differences, transport.ManagedFileUnreadable)
		case current.SHA256 != want.SHA256:
			differences = append(differences, transport.ManagedFileContent)
		}
	}
	return differences, mode, seen
}

// readManagedFile reads one regular file without following a link to another.
// The caller wipes the returned bytes.
func readManagedFile(path string) (managedFile, []byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return managedFile{}, nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > maxManagedFileBytes {
		return managedFile{}, nil, errors.New("not a regular file of a readable size")
	}
	handle, err := openManagedFile(path)
	if err != nil {
		return managedFile{}, nil, err
	}
	defer func() { _ = handle.Close() }()
	info, err := handle.Stat()
	if err != nil || !os.SameFile(before, info) {
		return managedFile{}, nil, errors.New("the file changed while it was read")
	}
	data, err := io.ReadAll(io.LimitReader(handle, maxManagedFileBytes))
	if err != nil {
		secret.Wipe(data)
		return managedFile{}, nil, err
	}
	file := managedFile{Path: path, SHA256: crypto.SHA256Hex(data), Size: info.Size(), ModTime: info.ModTime().UTC(), Mode: uint32(info.Mode().Perm())}
	file.UID, file.GID = fileOwner(info)
	return file, data, nil
}

// reapplyAccess gives the files of a destination the permissions and owner the
// agent left them with. Only the pre-write pass allows missing files to be
// recreated. Other failures must not become a new trusted baseline.
func (m *ManagedFiles) reapplyAccess(profile connector.LocalOpsConfig, targetID string, missingOK bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	restore := m.restore
	if restore == nil {
		restore = restoreAccess
	}
	var failures []error
	for path, file := range m.files {
		if file.TargetID != targetID {
			continue
		}
		if err := restore(profile, path, file); err != nil && (!missingOK || !errors.Is(err, fs.ErrNotExist)) {
			failure := fmt.Errorf("the permissions of %s could not be set back: %w", path, err)
			log.Printf("trstctl-agent: %v", failure)
			failures = append(failures, failure)
		}
	}
	return errors.Join(failures...)
}

// linkedFolder names an installed file of a destination whose folder is now
// reached through a link, or is "". A delivery resolves the link and would write
// over whatever stands behind it.
func (m *ManagedFiles) linkedFolder(targetID string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for path, file := range m.files {
		if file.TargetID != targetID {
			continue
		}
		folder := filepath.Dir(path)
		if resolved, err := filepath.EvalSymlinks(folder); err == nil && resolved != folder {
			return path
		}
	}
	return ""
}

func (m *ManagedFiles) saveLocked() {
	list := make([]managedFile, 0, len(m.files))
	for _, file := range m.files {
		list = append(list, file)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Path < list[j].Path })
	raw, err := json.Marshal(list)
	if err == nil {
		err = writeHostRollbackStateAtomic(m.path, raw)
	}
	if err != nil {
		log.Printf("trstctl-agent: the list of installed files could not be saved: %v", err)
	}
}

// retains says whether this host still holds the certificate and key of one delivery.
func (s *HostRollbackStore) retains(connectorName, targetID, fingerprint string) bool {
	connectorName, targetID, fingerprint, err := normalizeHostRollbackIdentity(connectorName, targetID, fingerprint)
	if err != nil {
		return false
	}
	lock := s.targetLock(connectorName, targetID)
	lock.Lock()
	defer lock.Unlock()
	state, err := s.load(connectorName, targetID)
	if err != nil {
		return false
	}
	defer wipeHostRollbackState(state)
	return state.Active != nil && state.Active.Fingerprint == fingerprint
}

// jobFiles is what a job says about the destination it works on.
type jobFiles struct {
	Connector              string `json:"connector"`
	TargetID               string `json:"target_id"`
	Fingerprint            string `json:"fingerprint"`
	PredecessorFingerprint string `json:"predecessor_fingerprint"`
}

// runWatched runs a job of a host agent and records every file it put in place.
// A purge, takedown or containment removes files on purpose, so they are
// forgotten.
func runWatched(hostProfile connector.LocalOpsConfig, hostRollback *HostRollbackStore, job Job, run func(connector.LocalOpsConfig) (bool, bool)) bool {
	watch := hostRollback.Files()
	defer watch.begin()()
	var written []string
	var mu sync.Mutex
	hostProfile.Written = func(paths []string) {
		mu.Lock()
		defer mu.Unlock()
		written = append(written, paths...)
	}
	var about jobFiles
	_ = json.Unmarshal(job.Payload, &about)
	done, filesComplete := run(hostProfile)
	switch job.Kind {
	case KindEndpointPurge, KindConnectorTakedown:
		if done {
			watch.Forget(about.TargetID)
		}
		return done
	}
	// A report can be accepted while an ordered unit failed. Only completed
	// file work may replace the trusted ownership/content record.
	if !filesComplete {
		return done
	}
	// The certificate is read from what was written: a renewal learns its
	// fingerprint only while it runs.
	fingerprint := writtenFingerprint(written)
	if fingerprint == "" {
		fingerprint = about.Fingerprint
	}
	slices.Sort(written)
	watch.Record(about.Connector, about.TargetID, fingerprint, slices.Compact(written))
	return done
}

func writtenFingerprint(paths []string) string {
	for _, path := range paths {
		_, data, err := readManagedFile(path)
		if err != nil {
			continue
		}
		info, inspectErr := certinfo.Inspect(data)
		secret.Wipe(data)
		if inspectErr == nil && !info.IsCA {
			return info.SHA256Fingerprint
		}
	}
	return ""
}
