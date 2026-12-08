// SPDX-License-Identifier: BUSL-1.1

package firstrun

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	linkPrefix        = "link: "
	expiresPrefix     = "expires: "
	fingerprintPrefix = "certificate-sha256: "
	// ClaimedMarker names the empty file the service leaves beside the link
	// file once the install is claimed, so `trstctl setup-link` can say so
	// without a datastore.
	ClaimedMarker = "claimed"
)

// Link is what the link file holds: the one-time URL (the secret is in its
// fragment), when it stops working, and the server certificate's fingerprint
// when the server uses one.
type Link struct {
	// URL holds the secret; the caller wipes it.
	URL         []byte
	ExpiresAt   time.Time
	Fingerprint string
}

// Wipe zeroes the link's URL.
func (l *Link) Wipe() { secret.Wipe(l.URL) }

// WriteLinkFile writes the link privately: the directory 0700, the file 0600,
// replaced atomically. Nothing about the secret is returned or logged.
func WriteLinkFile(path string, l Link) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the owner execute bit; 0700 is owner-only (CWE-732)
		return err
	}
	var body bytes.Buffer
	body.WriteString("trstctl first administrator setup link. It works once and expires at the time below.\n")
	body.WriteString(linkPrefix)
	body.Write(l.URL)
	body.WriteString("\n" + expiresPrefix + l.ExpiresAt.UTC().Format(time.RFC3339) + "\n")
	if l.Fingerprint != "" {
		body.WriteString(fingerprintPrefix + l.Fingerprint + "\n")
	}
	data := body.Bytes()
	defer secret.Wipe(data)
	tmp, err := os.CreateTemp(dir, ".setup-link-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// A claimed marker from an earlier life of this directory no longer holds.
	_ = os.Remove(filepath.Join(dir, ClaimedMarker))
	return os.Rename(tmp.Name(), path)
}

// ErrNoLink means there is no link file.
var ErrNoLink = errors.New("firstrun: no setup link file")

// ReadLinkFile reads the link file. The caller wipes the returned URL.
func ReadLinkFile(path string) (Link, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured setup link path (CWE-22)
	if errors.Is(err, os.ErrNotExist) {
		return Link{}, ErrNoLink
	}
	if err != nil {
		return Link{}, err
	}
	defer func() { _ = f.Close() }()
	var l Link
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 4096), 16<<10)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, linkPrefix):
			l.URL = []byte(strings.TrimPrefix(line, linkPrefix))
		case strings.HasPrefix(line, expiresPrefix):
			t, err := time.Parse(time.RFC3339, strings.TrimPrefix(line, expiresPrefix))
			if err != nil {
				return Link{}, fmt.Errorf("firstrun: setup link file has an unreadable expiry: %w", err)
			}
			l.ExpiresAt = t
		case strings.HasPrefix(line, fingerprintPrefix):
			l.Fingerprint = strings.TrimPrefix(line, fingerprintPrefix)
		}
	}
	if err := sc.Err(); err != nil {
		return Link{}, err
	}
	if len(l.URL) == 0 || l.ExpiresAt.IsZero() {
		return Link{}, errors.New("firstrun: setup link file is incomplete")
	}
	return l, nil
}

// RemoveLinkFile deletes the link file, if any.
func RemoveLinkFile(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// MarkClaimed removes the link file and leaves the claimed marker beside it.
func MarkClaimed(linkPath string) error {
	if err := RemoveLinkFile(linkPath); err != nil {
		return err
	}
	dir := filepath.Dir(linkPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ClaimedMarker), nil, 0o600)
}

// IsMarkedClaimed reports whether the claimed marker exists beside linkPath.
func IsMarkedClaimed(linkPath string) bool {
	_, err := os.Stat(filepath.Join(filepath.Dir(linkPath), ClaimedMarker))
	return err == nil
}
