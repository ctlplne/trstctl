// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/safefile"
)

// CheckMetricsTokenFile is the start's own check of server.metrics_token_file, for
// --check-config and for a start that would otherwise fail only once its database is up.
func CheckMetricsTokenFile(server config.Server) error {
	_, err := readMetricsTokenDigest(server.MetricsTokenFile)
	if err != nil {
		return fmt.Errorf("server.metrics_token_file (TRSTCTL_METRICS_TOKEN_FILE): %w", err)
	}
	return nil
}

// readMetricsTokenDigest loads one operator-owned 256-bit scrape token. Only
// its digest survives startup; the raw file bytes are wiped after validation. One line
// ending is allowed after the token, as "openssl rand -hex 32" writes it.
func readMetricsTokenDigest(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := safefile.ReadRegularPath(context.Background(), path, 67)
	if err != nil {
		return nil, fmt.Errorf("read metrics token file: %w", err)
	}
	defer secret.Wipe(raw)
	token := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	const want = "metrics token file must contain 64 lowercase hexadecimal characters, as `openssl rand -hex 32` prints them"
	if len(token) != 64 {
		return nil, errors.New(want)
	}
	for _, c := range token {
		if c < '0' || (c > '9' && c < 'a') || c > 'f' {
			return nil, errors.New(want)
		}
	}
	return crypto.SHA256Sum(token), nil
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
