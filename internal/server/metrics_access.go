// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/safefile"
)

// readMetricsTokenDigest loads one operator-owned 256-bit scrape token. Only
// its digest survives startup; the raw file bytes are wiped after validation.
func readMetricsTokenDigest(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := safefile.ReadRegularPath(context.Background(), path, 65)
	if err != nil {
		return nil, fmt.Errorf("read metrics token file: %w", err)
	}
	defer secret.Wipe(raw)
	if len(raw) != 64 {
		return nil, errors.New("metrics token file must contain exactly 64 lowercase hexadecimal characters")
	}
	for _, c := range raw {
		if c < '0' || (c > '9' && c < 'a') || c > 'f' {
			return nil, errors.New("metrics token file must contain exactly 64 lowercase hexadecimal characters")
		}
	}
	return crypto.SHA256Sum(raw), nil
}

func (s *Server) metricsAuthorized(r *http.Request) bool {
	if len(s.metricsTokenDigest) != 32 {
		return false
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return false
	}
	header := []byte(values[0])
	defer secret.Wipe(header)
	if !bytes.HasPrefix(header, []byte("Bearer ")) || len(header) != len("Bearer ")+64 {
		return false
	}
	candidate := header[len("Bearer "):]
	digest := crypto.SHA256Sum(candidate)
	defer secret.Wipe(digest)
	return crypto.ConstantTimeEqual(digest, s.metricsTokenDigest)
}
