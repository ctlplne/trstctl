// SPDX-License-Identifier: MIT
//go:build !darwin || !arm64 || !cgo

package embeddedpostgres

import (
	"bytes"
	"io"

	"github.com/xi2/xz"
)

func openPinnedPostgresXZ(archive []byte) (io.ReadCloser, error) {
	reader, err := xz.NewReader(bytes.NewReader(archive), maxPostgresDictionaryBytes)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(reader), nil
}
