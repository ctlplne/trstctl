// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/netsec"
)

// ValidateTransport refuses an external PostgreSQL DSN that can be talked into a
// plaintext session by a network attacker (C0396). sslmode=disable, allow and prefer
// (and a DSN with no sslmode, which libpq and pgx treat as prefer) all let the server,
// or anyone on the path, answer the TLS request with "N" and receive the password
// exchange and every tenant row in the clear. A server on a Unix socket or a loopback
// address has no network path to attack, so it is exempt; any other host needs
// sslmode=require or stronger (verify-full is recommended) unless postgres.allow_plaintext
// is set for an evaluation stack.
func (p Postgres) ValidateTransport() error {
	if p.AllowPlaintext || strings.TrimSpace(p.DSN) == "" {
		return nil
	}
	parsed, err := pgconn.ParseConfig(p.DSN)
	if err != nil {
		// The store reports a malformed DSN with its own message at open.
		return nil
	}
	// pgx lists every way it will try to connect: the primary attempt and, for prefer
	// and allow, a fallback to plaintext on the same host. Any attempt with no TLS
	// configuration is a plaintext session.
	attempts := append([]*pgconn.FallbackConfig{{Host: parsed.Host, TLSConfig: parsed.TLSConfig}}, parsed.Fallbacks...)
	for _, a := range attempts {
		if a.TLSConfig != nil || strings.HasPrefix(a.Host, "/") || netsec.IsLoopbackHost(a.Host) {
			continue
		}
		return fmt.Errorf("postgres.dsn for host %q permits an unencrypted session (sslmode disable, allow, prefer, or unset); use sslmode=require or verify-full, or set postgres.allow_plaintext=true (TRSTCTL_POSTGRES_ALLOW_PLAINTEXT=true) for an evaluation stack only", a.Host)
	}
	return nil
}
