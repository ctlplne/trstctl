// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package connector

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	testCertificate = "-----BEGIN CERTIFICATE-----\nbmV3\n-----END CERTIFICATE-----\n"
	testKey         = "-----BEGIN PRIVATE KEY-----\nbmV3\n-----END PRIVATE KEY-----\n"
)

func modeOf(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func putFile(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte("previous"), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// A replaced file keeps who may read it, a private key is never left readable by
// others or writable by a group, and a new file gets the usual mode.
func TestReplacedAndNewFilesKeepTheirReaders(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name, data string
		before     os.FileMode // 0: no file yet
		want       os.FileMode
	}{
		{"cert.pem", testCertificate, 0o644, 0o644},
		{"group.pem", testCertificate, 0o640, 0o640},
		{"group.key", testKey, 0o640, 0o640},
		{"open.key", testKey, 0o664, 0o640},
		{"bundle.pem", testCertificate + testKey, 0o666, 0o640},
		{"keystore.p12", "\x30\x82binary", 0o640, 0o640},
		{"new.pem", testCertificate, 0, 0o644},
		{"new.key", testKey, 0, 0o600},
		{"new.p12", "\x30\x82binary", 0, 0o600},
	}
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{dir}})
	if err != nil {
		t.Fatal(err)
	}
	for _, install := range []struct {
		name  string
		write func(path string, data []byte) error
	}{
		{"direct", ops.WriteFile},
		{"activation", func(path string, data []byte) error {
			batch := &localActivation{localOps: ops.(*localOps), family: "nginx"}
			if err := batch.WriteFile(path, data); err != nil {
				return err
			}
			if err := batch.publish(t.Context()); err != nil {
				return err
			}
			return batch.finish(true)
		}},
	} {
		for _, c := range cases {
			t.Run(install.name+"/"+c.name, func(t *testing.T) {
				path := filepath.Join(dir, install.name+"-"+c.name)
				if c.before != 0 {
					putFile(t, path, c.before)
				}
				if err := install.write(path, []byte(c.data)); err != nil {
					t.Fatal(err)
				}
				if got := modeOf(t, path); got != c.want {
					t.Fatalf("mode %04o, want %04o", got, c.want)
				}
			})
		}
	}
}
