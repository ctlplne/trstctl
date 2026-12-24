// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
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
