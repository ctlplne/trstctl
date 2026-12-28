// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"errors"
	"fmt"
	"strings"
)

// SignerAuthority is how the control plane reaches the approval authority
// (trstctl-authority), which approves each privileged signature.
type SignerAuthority struct {
	// Addresses are host:port of one authority, or of two tried in this order.
	Addresses []string `json:"addresses,omitempty"`
	// ServerName is the name in the authority's certificate.
	ServerName string `json:"server_name,omitempty"`
	CertFile   string `json:"cert_file,omitempty"`
	KeyFile    string `json:"key_file,omitempty"`
	CAFile     string `json:"ca_file,omitempty"`
	// Pin is the hex SHA-256 of the authority's public key.
	Pin string `json:"pin,omitempty"`
}

// Configured reports whether an approval authority is set up.
func (a SignerAuthority) Configured() bool { return len(a.Addresses) > 0 }

func validateSignerAuthority(c *Config) []error {
	a := c.Signer.Authority
	if !a.Configured() {
		if a.CertFile != "" || a.KeyFile != "" || a.CAFile != "" || a.Pin != "" {
			return []error{errors.New("signer.authority needs addresses: host:port of the approval authority")}
		}
		return nil
	}
	var errs []error
	if a.CertFile == "" || a.KeyFile == "" || a.CAFile == "" || a.Pin == "" {
		errs = append(errs, errors.New("signer.authority needs cert_file, key_file, ca_file and pin; \"trstctl-authority init\" writes all four"))
	}
	if len(a.Addresses) > 2 {
		errs = append(errs, errors.New("signer.authority.addresses takes one address, or two for a second authority"))
	}
	if c.Signer.AuthTokenCommand != "" {
		errs = append(errs, errors.New("signer.authority and signer.auth_token_command are two ways to the same answer; set one of them"))
	}
	if c.Signer.AllowCoResidentAuthorizer {
		errs = append(errs, errors.New("signer.authority and signer.allow_co_resident_authorizer are mutually exclusive"))
	}
	return errs
}

// ProductionGuide is the page that says how to change each evaluation setting.
const ProductionGuide = "docs/production.md#evaluation-settings"

// EvaluationSettings names every setting that still belongs to an evaluation
// and not to a production installation, with what to do about it.
func (c *Config) EvaluationSettings() []string {
	var out []string
	add := func(found bool, setting, do string) {
		if found {
			out = append(out, setting+": "+do)
		}
	}
	add(c.Postgres.Mode == PostgresBundled, "postgres.mode=bundled", "use your own PostgreSQL with a standby (postgres.mode=external)")
	add(c.Postgres.AllowPlaintext, "postgres.allow_plaintext", "connect with TLS (sslmode=verify-full)")
	add(c.NATS.Mode == NATSEmbedded, "nats.mode=embedded", "use a NATS cluster of three (nats.mode=external)")
	add(c.NATS.AllowPlaintextDev, "nats.allow_plaintext_dev", "connect with TLS and credentials")
	add(c.NATS.Mode == NATSExternal && (c.NATS.AllowSingleReplica || c.NATS.Replicas < 3), "nats.replicas below 3", "keep each event on three NATS servers (nats.replicas=3, no nats.allow_single_replica)")
	add(c.Server.TLS.Mode == TLSDisabled, "server.tls.mode=disabled", "serve HTTPS with a certificate your users' browsers trust")
	add(c.Server.TLS.Mode == TLSInternal, "server.tls.mode=internal", "serve HTTPS with a certificate your users' browsers trust (server.tls.mode=file)")
	add(c.Signer.Mode != SignerExternal, "signer.mode=child", "run the signer as a service of its own (signer.mode=external)")
	add(c.Signer.Mode == SignerChild && c.Signer.Authority.Configured(), "signer.authority with signer.mode=child",
		"the control plane can read the child signer's authorization secret; run the signer as its own service (signer.mode=external)")
	add(c.Signer.AllowCoResidentAuthorizer, "signer.allow_co_resident_authorizer", "let an approval authority approve privileged signatures (signer.authority)")
	add(!c.Signer.AllowCoResidentAuthorizer && !c.Signer.Authority.Configured() && c.Signer.AuthTokenCommand == "",
		"no approval authority", "set up trstctl-authority (signer.authority)")
	add(c.Signer.AllowInsecureDevNonLinux, "signer.allow_insecure_dev_nonlinux", "run the signer on Linux")
	add(strings.EqualFold(c.Setup.PrintLink, "always"), "setup.print_link=always", "keep the first administrator's link out of the logs (setup.print_link=auto)")
	return out
}

// validateProduction refuses an installation that is declared to be production
// while any evaluation setting remains, and names all of them at once.
func validateProduction(c *Config) []error {
	if !c.Production {
		return nil
	}
	found := c.EvaluationSettings()
	if len(found) == 0 {
		return nil
	}
	return []error{fmt.Errorf("production is set, and these are still evaluation settings (%s says how to change each):\n  - %s",
		ProductionGuide, strings.Join(found, "\n  - "))}
}
