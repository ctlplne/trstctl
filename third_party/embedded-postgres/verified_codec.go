// SPDX-License-Identifier: MIT

package embeddedpostgres

import (
	"archive/tar"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
)

// The caller has already authenticated the exact compressed bytes. This Mac
// release has one LZMA2 block with an 8 MiB dictionary. Only this digest can
// use the system decoder, whose CLI has no dictionary-limit option. A new
// release uses the bounded Go decoder until its compression profile is known.
const darwinArm64Postgres1616XZ = "4b1a2377d4d647bde3ff5581c9d1af48aae3a57f5cd4e00171007555c47bcba3"

func extractAuthenticatedArchive(archive []byte, authenticatedDigest string, root *os.Root) error {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || authenticatedDigest != darwinArm64Postgres1616XZ {
		return extractVerifiedArchive(archive, root)
	}
	cmd := exec.Command("/usr/bin/compression_tool", "-decode", "-a", "lzma")
	cmd.Env = []string{}
	cmd.Stdin = bytes.NewReader(archive)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return extractVerifiedArchive(archive, root)
		}
		return err
	}
	const tarSize = 309114880
	const tarSHA256 = "50517fead1e022b943cc3939649e2854885f6146904e30037723736146fc1e3f"
	extractErr := extractPinnedTar(out, root, tarSize, tarSHA256)
	if extractErr != nil {
		_ = cmd.Process.Kill() // the reader has stopped consuming stdout
	}
	return errors.Join(extractErr, cmd.Wait())
}

// All entries remain in the private unpublished tree until the process exits
// successfully and the size and digest of its entire output have matched.
func extractPinnedTar(source io.Reader, root *os.Root, size int64, digest string) error {
	bounded := &io.LimitedReader{R: source, N: size + 1}
	hash := boundarycrypto.NewSHA256()
	stream := io.TeeReader(bounded, hash)
	if err := extractVerifiedTar(tar.NewReader(stream), root); err != nil {
		return err
	}
	// tar.Reader can finish before the decoder returns its final padding.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return err
	}
	if bounded.N != 1 || hex.EncodeToString(hash.Sum(nil)) != digest {
		return errors.New("postgres decoded archive size or SHA-256 mismatch")
	}
	return nil
}
