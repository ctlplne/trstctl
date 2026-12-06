// SPDX-License-Identifier: BUSL-1.1

package scancollect

import (
	"archive/zip"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A log archive entry named with "..", or an absolute path, never lands
// outside the collection directory.
func TestLogArchiveTraversalEntriesStayInsideTheCollection(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "collect")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"../escape.txt", "/abs-escape.txt", "a/../../escape2.txt", "ok.txt"} {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("x"))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	w := &writer{dir: target, budget: 1 << 20}
	if err := w.unzip(context.Background(), "run1/", buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	var outside []string
	_ = filepath.WalkDir(parent, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && !strings.HasPrefix(p, target+string(filepath.Separator)) {
			outside = append(outside, p)
		}
		return nil
	})
	if len(outside) != 0 {
		t.Fatalf("files written outside the collection: %v", outside)
	}
	if w.entries == 0 {
		t.Fatal("the benign entry was not collected")
	}
}
