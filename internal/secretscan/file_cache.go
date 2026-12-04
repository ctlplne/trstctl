// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// maxFileCacheBytes bounds what one FileCache holds.
const maxFileCacheBytes = 16 << 20

// FileCache reads each scanned file once for a whole run (M0062). Validity,
// leaked-credential and decoy matching all look at the finding's file; with
// one cache they share a single read of it instead of one read each per
// finding. The cached bytes are secret-bearing, so Close wipes them. A nil
// *FileCache reads the file afresh every time. Not safe for concurrent use.
type FileCache struct {
	files map[string][]byte
	size  int
}

// NewFileCache returns an empty cache. The caller calls Close when the run ends.
func NewFileCache() *FileCache { return &FileCache{files: map[string][]byte{}} }

// Read returns file, a path in or under root, through root. The bytes are
// shared: the caller must neither modify nor wipe them. On a nil cache the
// bytes are a fresh copy that the caller owns.
func (c *FileCache) Read(root, file string) ([]byte, error) {
	if c == nil {
		return readScannedFile(root, file)
	}
	key := filepath.Clean(root) + "\x00" + filepath.Clean(file)
	if data, ok := c.files[key]; ok {
		return data, nil
	}
	data, err := readScannedFile(root, file)
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileCacheBytes {
		// Never more than the read limit, but keep the bound explicit.
		secret.Wipe(data)
		return nil, errors.New("secretscan: the finding's file is too large to cache")
	}
	if c.size+len(data) > maxFileCacheBytes {
		c.Close()
	}
	c.files[key] = data
	c.size += len(data)
	return data, nil
}

// Close wipes every cached file. The cache may be used again afterward.
func (c *FileCache) Close() {
	if c == nil {
		return
	}
	for k, data := range c.files {
		secret.Wipe(data)
		delete(c.files, k)
	}
	c.size = 0
}

// Reads the file through c and reports whether the caller owns the bytes.
func (c *FileCache) read(root, file string) (data []byte, owned bool, err error) {
	data, err = c.Read(root, file)
	return data, c == nil, err
}

// ReadFindingLine is the package's ReadFindingLine reading through the cache.
func (c *FileCache) ReadFindingLine(root, file string, line, following int) (FindingLine, error) {
	if line < 1 || following < 0 || strings.TrimSpace(root) == "" {
		return FindingLine{}, errors.New("secretscan: the finding names no line in a scanned tree")
	}
	data, owned, err := c.read(root, file)
	if err != nil {
		return FindingLine{}, err
	}
	if owned {
		defer secret.Wipe(data)
	}
	return findingLineIn(data, line, following)
}

// MatchKnownValue is the package's MatchKnownValue reading through the cache.
func (c *FileCache) MatchKnownValue(root, file string, line int, known []KnownValue) (KnownValue, bool) {
	if len(known) == 0 || line < 1 || strings.TrimSpace(root) == "" {
		return KnownValue{}, false
	}
	data, owned, err := c.read(root, file)
	if err != nil {
		return KnownValue{}, false
	}
	if owned {
		defer secret.Wipe(data)
	}
	text, err := contextLines(data, line, 1)
	if err != nil {
		return KnownValue{}, false
	}
	defer secret.Wipe(text)
	for _, k := range known {
		if len(k.Value) >= MinKnownValueBytes && bytes.Contains(text, k.Value) {
			return k, true
		}
	}
	return KnownValue{}, false
}
