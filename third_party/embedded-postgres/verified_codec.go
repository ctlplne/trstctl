// SPDX-License-Identifier: MIT

package embeddedpostgres

import (
	"archive/tar"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"runtime"

	boundarycrypto "trstctl.com/trstctl/internal/crypto"
)

// The authenticated macOS release has a known 8 MiB XZ dictionary and
// an independently pinned decoded TAR. Other releases use the Go decoder's
// dictionary limit before allocating decompression state.
const darwinArm64Postgres1616XZ = "4b1a2377d4d647bde3ff5581c9d1af48aae3a57f5cd4e00171007555c47bcba3"

func extractAuthenticatedArchive(archive []byte, authenticatedDigest string, root *os.Root) error {
	if runtime.GOOS != "darwin" || runtime.GOARCH != "arm64" || authenticatedDigest != darwinArm64Postgres1616XZ {
		return extractVerifiedArchive(archive, root)
	}
	reader, err := openPinnedPostgresXZ(archive)
	if err != nil {
		return err
	}
	const tarSize = 309114880
	const tarSHA256 = "50517fead1e022b943cc3939649e2854885f6146904e30037723736146fc1e3f"
	return errors.Join(extractPinnedTar(reader, root, tarSize, tarSHA256), reader.Close())
}

// The private tree is published only after the complete TAR, including its
// trailing padding, matches the pinned size and digest.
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
