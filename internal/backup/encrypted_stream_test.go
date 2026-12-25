// SPDX-License-Identifier: BUSL-1.1

package backup_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/backup"
	"trstctl.com/trstctl/internal/crypto"
)

func TestEncryptedStreamHidesItsContentAndKeepsItsPlace(t *testing.T) {
	path, key := filepath.Join(t.TempDir(), "events.jsonl.enc"), bytes.Repeat([]byte{5}, 32)
	aad := backup.FullBackupArtifactAAD("event-log")
	line := `{"actor":"ana@customer.example","type":"identity.created"}` + "\n"
	want := strings.Repeat(line, 5000)
	w, err := backup.CreateEncryptedStream(path, key, aad)
	if err != nil {
		t.Fatal(err)
	}
	for range 5000 {
		if _, err := io.WriteString(w, line); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if sum, n := w.Plaintext(); sum != crypto.SHA256Hex([]byte(want)) || n != int64(len(want)) {
		t.Errorf("plaintext digest %s of %d bytes does not describe what was written", sum, n)
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- the test's own temp file (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("customer.example")) || bytes.Contains(raw, []byte("identity.created")) {
		t.Error("the encrypted artifact is readable")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the artifact is open to other users: %v %v", info.Mode(), err)
	}

	read := func(path string, key []byte, aad string) (string, error) {
		r, err := backup.OpenEncryptedStream(path, key, aad)
		if err != nil {
			return "", err
		}
		defer func() { _ = r.Close() }()
		data, err := io.ReadAll(r)
		return string(data), err
	}
	if got, err := read(path, key, aad); err != nil || got != want {
		t.Fatalf("read back %d bytes, %v", len(got), err)
	}
	if _, err := read(path, bytes.Repeat([]byte{6}, 32), aad); err == nil {
		t.Error("another key opened the artifact")
	}
	if _, err := read(path, key, backup.FullBackupArtifactAAD("postgres-state")); err == nil {
		t.Error("the artifact opened in another artifact's place")
	}
	header, body, _ := bytes.Cut(raw, []byte("\n"))
	cut := filepath.Join(t.TempDir(), "cut.enc")
	for name, damaged := range map[string][]byte{
		"cut off":          raw[:len(raw)-20],
		"a changed header": append(append(bytes.Replace(header, []byte(`"version":1`), []byte(`"version":1 `), 1), '\n'), body...),
		"no header":        body,
		"empty":            nil,
	} {
		if err := os.WriteFile(cut, damaged, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := read(cut, key, aad); err == nil {
			t.Errorf("%s: the artifact opened", name)
		}
	}
}
