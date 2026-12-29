// SPDX-License-Identifier: BUSL-1.1

// Package tokentest builds the software-token fixtures for PKCS#11 integration tests.
package tokentest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// ImageBuild describes one checkout-pinned Docker build for a token test.
type ImageBuild struct {
	Args   []string
	t      *testing.T
	output *os.Root
}

// Inventory names the fixture of the Core's own token tests. It is outside ee/,
// so a copy of the source without the commercial code can build it.
const Inventory = "inventory"

// PrepareImage supplies arguments to the test's Docker runner and reserves
// a private file for the immutable image ID returned by that build.
func PrepareImage(t *testing.T, repoRoot, fixture string) *ImageBuild {
	t.Helper()
	dir := filepath.Join("ee", "kms", "pkcs11", "testdata", fixture)
	switch fixture {
	case "softhsm", "kryoptic":
	case Inventory:
		dir = filepath.Join("internal", "testutil", "tokentest", "testdata", "softhsm")
	default:
		t.Fatalf("unknown software-token fixture %q", fixture)
	}
	repo, err := os.OpenRoot(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			t.Error(err)
		}
	}()
	module, err := repo.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	version := ""
	for line := range strings.SplitSeq(string(module), "\n") {
		if v, ok := strings.CutPrefix(line, "toolchain go"); ok {
			version = strings.TrimSpace(v)
			break
		}
	}
	if version == "" {
		t.Fatal("go.mod must declare the Go toolchain for the token tests")
	}
	pins, err := repo.ReadFile(".github/base-image-digests.env")
	if err != nil {
		t.Fatal(err)
	}
	key := "GOLANG_" + strings.ReplaceAll(version, ".", "_") + "_BOOKWORM="
	var digest string
	for line := range strings.SplitSeq(string(pins), "\n") {
		if v, ok := strings.CutPrefix(line, key); ok {
			digest = strings.TrimSpace(v)
			break
		}
	}
	if !imageDigest.MatchString(digest) {
		t.Fatalf("missing or invalid %s in .github/base-image-digests.env", key)
	}
	base := "golang:" + version + "-bookworm@" + digest
	output, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := output.Close(); err != nil {
			t.Error(err)
		}
	})
	return &ImageBuild{
		Args: []string{
			"build", "--load", "--progress=plain", "--build-arg", "BUILD_IMAGE=" + base,
			"--iidfile", filepath.Join(output.Name(), "image-id"),
			filepath.Join(repoRoot, dir),
		},
		t: t, output: output,
	}
}

// ImageID checks the Docker result before reading the image ID for the run.
func (b *ImageBuild) ImageID(logs []byte, buildErr error) string {
	b.t.Helper()
	if buildErr != nil {
		b.t.Fatalf("build software-token image: %v\n%s", buildErr, logs)
	}
	raw, err := b.output.ReadFile("image-id")
	if err != nil {
		b.t.Fatal(err)
	}
	id := strings.TrimSpace(string(raw))
	if !imageDigest.MatchString(id) {
		b.t.Fatalf("Docker returned an invalid image ID %q", id)
	}
	return id
}
