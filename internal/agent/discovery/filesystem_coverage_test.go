// SPDX-License-Identifier: BUSL-1.1

package discovery_test

import (
	"context"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/discovery"
)

func TestCertificateInventoryDistinguishesIncompleteScans(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	empty, summary, err := discovery.NewFilesystemSource(dir, other).Scan(t.Context())
	if err != nil || len(empty) != 0 || !summary.Complete() || len(summary.Scope) != 64 {
		t.Fatalf("empty scan: %+v %v", summary, err)
	}
	_, reverse, err := discovery.NewFilesystemSource(other, dir, dir).Scan(t.Context())
	if err != nil || summary.Scope != reverse.Scope {
		t.Fatal("scope changed when the same directory list was reordered")
	}
	_, narrow, err := discovery.NewFilesystemSource(dir).Scan(t.Context())
	if err != nil || narrow.Scope == summary.Scope {
		t.Fatal("scope did not change when a directory was dropped")
	}

	mustWrite(t, filepath.Join(dir, "readme.txt"), []byte("plain text"))
	mustWrite(t, filepath.Join(dir, "request.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{1, 2}}))
	mustWrite(t, filepath.Join(dir, "leaf.crt"), []byte(cert1))
	rows, good, err := discovery.NewFilesystemSource(dir).Scan(t.Context())
	if err != nil || !good.Complete() || good.Scope != narrow.Scope || len(rows) != 1 {
		t.Fatalf("mixed files: %d rows %+v err=%v", len(rows), good, err)
	}

	bad := []byte("-----BEGIN CERTIFICATE-----\nnot-valid!\n-----END CERTIFICATE-----\n")
	mustWrite(t, filepath.Join(dir, "bad.pem"), bad)
	mustWrite(t, filepath.Join(dir, "bad.der"), []byte("invalid"))
	mustWrite(t, filepath.Join(dir, "plain.pem"), []byte("not a PEM file"))
	mustWrite(t, filepath.Join(dir, "chain.pem"), append(append([]byte(cert2), bad...), []byte(cert3)...))
	mustWrite(t, filepath.Join(dir, "broken.crt"), append([]byte(cert4), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2}})...))
	rows, partial, err := discovery.NewFilesystemSource(dir).Scan(t.Context())
	if err != nil || len(rows) != 4 || partial.Complete() || partial.Malformed != 5 || partial.Unreadable != 0 || partial.Limited != 0 {
		t.Fatalf("incomplete scan: %d rows %+v err=%v", len(rows), partial, err)
	}
	for _, f := range rows {
		if filepath.Base(f.Location) == "broken.crt" && len(f.Chain) > 0 {
			t.Fatal("malformed certificate entered the chain")
		}
	}
	var count int
	for _, c := range []string{cert1, cert2, cert3, cert4} {
		if fingerprints(rows)[fingerprint(t, c)] {
			count++
		}
	}
	if count != 4 {
		t.Fatal("valid siblings were lost")
	}
}

func TestCertificateInventoryBoundsAndMissingRoot(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "bundle.pem"), []byte(strings.Repeat(cert1, 129)))
	mustWrite(t, filepath.Join(dir, "large.file"), make([]byte, 1024*1024+1))
	rows, report, err := discovery.NewFilesystemSource(dir, filepath.Join(dir, "absent")).Scan(t.Context())
	if err != nil || len(rows) != 128 || report.Complete() || report.Limited != 1 || report.Unreadable != 2 ||
		!strings.Contains(report.SkippedText(), "large.file") {
		t.Fatalf("scan bounds: %d rows %+v err=%v", len(rows), report, err)
	}
	if _, e := os.Stat(filepath.Join(dir, "absent")); !os.IsNotExist(e) {
		t.Fatal("missing directory was created")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, report, err := discovery.NewFilesystemSource(dir).Scan(ctx); !errors.Is(err, context.Canceled) || report.Complete() {
		t.Fatalf("cancelled scan: %+v, err=%v", report, err)
	}
	if _, report, err := discovery.NewFilesystemSource().Scan(t.Context()); err != nil || report.Complete() {
		t.Fatalf("empty configuration: %+v, err=%v", report, err)
	}
}
