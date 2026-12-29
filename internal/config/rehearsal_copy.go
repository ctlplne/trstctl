// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"fmt"
	"net"
)

// RehearsalCopy marks a restored copy of an installation that is only looked at.
// The copy has the original's settings, and with them it would take jobs from
// the live agents, send real mail and order real certificates.
type RehearsalCopy struct {
	// Enabled turns the copy's restrictions on.
	Enabled bool `json:"enabled,omitempty"`
	// Addr is where the copy serves the console. Empty means a free port on
	// this computer alone. Set it only where something else already keeps the
	// port on this computer, such as a container whose port is published to
	// 127.0.0.1.
	Addr string `json:"addr,omitempty"`
}

// ApplyRehearsalCopy replaces every setting that would let a rehearsal copy be
// reached from elsewhere or reach out by itself. The workers that send and
// schedule are not started at all; the server reads Enabled for that.
func (c *Config) ApplyRehearsalCopy() error {
	if !c.RehearsalCopy.Enabled {
		return nil
	}
	c.Server.Addr = c.RehearsalCopy.Addr
	if c.Server.Addr == "" {
		c.Server.Addr = "127.0.0.1:0"
	}
	c.Server.PublicOrigin, c.Server.PublishedPort, c.Server.TrustedProxies = "", "", nil
	c.AgentChannel.Enabled = false
	c.CA.PublicationHTTPAddr = ""
	c.Audit.ArchiveObjectStore = false
	c.Telemetry.Enabled = false
	c.OTLP.Enabled = false
	p := &c.Protocols
	p.Profile, p.ESTMTLSAddr, p.SCEPPlainHTTP = "", "", false
	p.ACME.Enabled, p.EST.Enabled, p.SCEP.Enabled, p.CMP.Enabled, p.TSA.Enabled = false, false, false, false, false
	p.KMIP.Enabled, p.SPIFFE.Enabled, p.SSH.Enabled = false, false, false
	if c.Postgres.Mode == PostgresBundled {
		port, err := freeLoopbackPort()
		if err != nil {
			return fmt.Errorf("rehearsal copy: find a free port for the bundled PostgreSQL: %w", err)
		}
		c.Postgres.Port = port
	}
	return nil
}

func freeLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port, nil
}
