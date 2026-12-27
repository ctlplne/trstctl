// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/backup"
)

// backupSetPrefix starts the name of every set that a directory argument creates, so that the
// newest set is the last name in sorted order.
const backupSetPrefix = "trstctl-"

// newBackupSetDir turns an argument that ends with a slash into a new set inside that directory,
// named after the time of the backup. Any other argument names the set itself.
func newBackupSetDir(arg string, now time.Time) string {
	if !strings.HasSuffix(arg, "/") {
		return arg
	}
	return filepath.Join(arg, backupSetPrefix+now.UTC().Format("20060102-150405Z"))
}

// newestBackupSetDir turns an argument that ends with a slash into the newest complete set
// inside that directory. A set that a failed backup left without its manifest is not complete.
func newestBackupSetDir(arg string) (string, error) {
	if !strings.HasSuffix(arg, "/") {
		return arg, nil
	}
	entries, err := os.ReadDir(arg)
	if err != nil {
		return "", fmt.Errorf("look for a backup in %s: %w", arg, err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), backupSetPrefix) {
			continue
		}
		if info, err := os.Stat(filepath.Join(arg, entry.Name(), backup.FullManifestName)); err == nil && info.Mode().IsRegular() {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("%s holds no complete backup (a folder named %s... with a %s)", arg, backupSetPrefix, backup.FullManifestName)
	}
	sort.Strings(names)
	return filepath.Join(arg, names[len(names)-1]), nil
}

// listedArtifacts counts the parts of a set as the operator knows them: the
// manifest's note of the schema version is not one.
func listedArtifacts(m backup.FullManifest) int {
	if m.DatabaseSchema() == 0 {
		return len(m.Artifacts)
	}
	return len(m.Artifacts) - 1
}

// printOlderForm says how a set of an older release's database differs, because
// the two files of its history are not encrypted.
func printOlderForm(w io.Writer, m backup.FullManifest) {
	schema := m.DatabaseSchema()
	if schema == 0 || schema > backup.LastPlainStreamSchema {
		return
	}
	_, _ = fmt.Fprintf(w, "The database is at schema version %d, of release 0.7.5 or earlier, so this backup is written in the form that release can restore: "+
		"the signing keys are encrypted, the event history (events.jsonl) and the database rows (postgres-state.jsonl) are not. Keep the folder as private as the keys.\n", schema)
}
