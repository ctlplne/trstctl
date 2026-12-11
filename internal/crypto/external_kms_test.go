// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/kmswrap"
)

func TestExternalKMSWrapsDEKViaCommandAdapter(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Resolve the already-built native fixture by name, even if the directory
	// containing the test binary has spaces on Windows.
	t.Setenv("PATH", filepath.Dir(exe)+string(os.PathListSeparator)+os.Getenv("PATH"))
	helper := filepath.Base(exe) + " " + kmsFixtureMode
	wrapper, err := kmswrap.NewExternalKMSWrapper(kmswrap.ExternalKMSConfig{
		Provider:    "awskms",
		KeyRef:      "arn:aws:kms:us-east-1:111122223333:key/trstctl-test",
		WrapCommand: helper,
		Timeout:     30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewExternalKMSWrapper: %v", err)
	}
	if wrapper.Provider() != "awskms" || wrapper.KeyRef() == "" {
		t.Fatalf("wrapper metadata = %q/%q", wrapper.Provider(), wrapper.KeyRef())
	}

	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = byte(i * 7)
	}
	wrapped, err := wrapper.WrapDEK(dek)
	if err != nil {
		t.Fatalf("WrapDEK: %v", err)
	}
	want := bytes.Clone(dek)
	slices.Reverse(want)
	if !bytes.Equal(wrapped, append([]byte("kmswrap:"), want...)) {
		t.Fatal("external adapter returned the wrong envelope or payload")
	}
	opened, err := wrapper.UnwrapDEK(wrapped)
	if err != nil {
		t.Fatalf("UnwrapDEK: %v", err)
	}
	if !bytes.Equal(opened, dek) {
		t.Fatal("external KMS wrapper did not round-trip the DEK")
	}
}

func TestExternalKMSRejectsIncompleteConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  kmswrap.ExternalKMSConfig
	}{
		{name: "missing provider", cfg: kmswrap.ExternalKMSConfig{KeyRef: "key", WrapCommand: "/bin/true"}},
		{name: "missing key ref", cfg: kmswrap.ExternalKMSConfig{Provider: "awskms", WrapCommand: "/bin/true"}},
		{name: "missing command", cfg: kmswrap.ExternalKMSConfig{Provider: "awskms", KeyRef: "key"}},
		{name: "negative timeout", cfg: kmswrap.ExternalKMSConfig{Provider: "awskms", KeyRef: "key", WrapCommand: "/bin/true", Timeout: -time.Second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := kmswrap.NewExternalKMSWrapper(tt.cfg); err == nil {
				t.Fatalf("NewExternalKMSWrapper(%+v) succeeded, want validation failure", tt.cfg)
			}
		})
	}
}

const kmsFixtureMode = "test-external-kms-adapter"

// The test executable also serves as the separately launched vendor adapter.
// It receives exactly the arguments and binary stdin that a real helper gets.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == kmsFixtureMode {
		os.Exit(runKMSCommandFixture(os.Args[2:]))
	}
	os.Exit(m.Run())
}

func runKMSCommandFixture(args []string) int {
	if len(args) != 3 || args[1] != "awskms" || args[2] != "arn:aws:kms:us-east-1:111122223333:key/trstctl-test" {
		return 2
	}
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		return 3
	}
	marker := []byte("kmswrap:")
	switch args[0] {
	case "wrap":
		slices.Reverse(data)
		data = append(marker, data...)
	case "unwrap":
		var ok bool
		data, ok = bytes.CutPrefix(data, marker)
		if !ok {
			return 4
		}
		slices.Reverse(data)
	default:
		return 5
	}
	if _, err = os.Stdout.Write(data); err != nil {
		return 6
	}
	return 0
}
