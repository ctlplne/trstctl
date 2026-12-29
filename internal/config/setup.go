// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"
)

// Setup is the first-run block: whether a fresh install creates its one default
// organization and issues a one-time setup link for the first administrator.
type Setup struct {
	// KubernetesPod records the service-host marker at configuration load.
	// A pod's terminal can be collected by its log driver.
	KubernetesPod bool `json:"-"`
	// FirstRun is "auto" (the default) or "off". Auto acts only on an empty
	// install with no identity provider and no managed-offering provider tenant.
	// Provider and multi-tenant deployments set "off".
	FirstRun string `json:"first_run,omitempty"`
	// SecretTTL is how long a setup secret works (a Go duration; default 60m,
	// at most 24h).
	SecretTTL string `json:"secret_ttl,omitempty"`
	// PrintLink is "auto" (the default: print to a terminal, otherwise write the
	// link file), "always" (print even without a terminal; for a disposable
	// evaluation stack) or "never" (always the file).
	PrintLink string `json:"print_link,omitempty"`
	// SecretFile optionally pre-seeds the setup secret for automation (for
	// example from a Kubernetes Secret). The secret is read, never printed, and
	// is valid for at most 24h from the first boot that reads it.
	SecretFile string `json:"secret_file,omitempty"`
	// LinkFile is where a start without a terminal writes the link. The
	// `trstctl setup-link` command reads this same file.
	LinkFile string `json:"link_file,omitempty"`
	// ClaimLoopbackOnly, when true, accepts the first-administrator claim only
	// from a client whose address is loopback (the machine itself, or through a
	// trusted proxy that reports one). It is off by default.
	ClaimLoopbackOnly bool `json:"claim_loopback_only,omitempty"`
}

const (
	// SetupFirstRunAuto creates the default organization and issues a setup link.
	SetupFirstRunAuto = "auto"
	// SetupFirstRunOff keeps today's flow: no default organization, no link.
	SetupFirstRunOff = "off"

	// SetupPrintLinkAuto prints on a terminal and writes the file otherwise.
	SetupPrintLinkAuto = "auto"
	// SetupPrintLinkAlways prints even when stderr is not a terminal.
	SetupPrintLinkAlways = "always"
	// SetupPrintLinkNever never prints; the link is only in the file.
	SetupPrintLinkNever = "never"

	// DefaultSetupSecretTTL is how long a setup secret works by default.
	DefaultSetupSecretTTL = 60 * time.Minute
	// MaxSetupSecretTTL is the longest setup secret lifetime a deployment may set.
	MaxSetupSecretTTL = 24 * time.Hour
	// DefaultSetupLinkFile is where the setup link is written without a terminal.
	DefaultSetupLinkFile = "data/setup/first-admin-link.txt"
)

func defaultSetup() Setup {
	return Setup{
		FirstRun: SetupFirstRunAuto, SecretTTL: DefaultSetupSecretTTL.String(),
		PrintLink: SetupPrintLinkAuto, LinkFile: DefaultSetupLinkFile,
	}
}

// SecretTTLDuration parses SecretTTL, defaulting to DefaultSetupSecretTTL when empty.
func (s Setup) SecretTTLDuration() (time.Duration, error) {
	if strings.TrimSpace(s.SecretTTL) == "" {
		return DefaultSetupSecretTTL, nil
	}
	d, err := time.ParseDuration(s.SecretTTL)
	if err != nil {
		return 0, fmt.Errorf("setup.secret_ttl %q: %w", s.SecretTTL, err)
	}
	return d, nil
}

// FirstRunEnabled reports whether the install may create its default organization.
func (s Setup) FirstRunEnabled() bool { return s.FirstRun != SetupFirstRunOff }

// IdentityProviderConfigured reports whether any browser identity provider is
// configured. A deployment with one signs administrators in through it, so
// first run stays out of the way.
func (a Auth) IdentityProviderConfigured() bool {
	return a.OIDC.Enabled || a.SAML.Enabled || a.LDAP.Enabled || a.Kerberos.Enabled || a.NTLM.Enabled
}

func validateSetupConfig(c *Config) []error {
	var errs []error
	switch c.Setup.FirstRun {
	case "", SetupFirstRunAuto, SetupFirstRunOff:
	default:
		errs = append(errs, fmt.Errorf("setup.first_run must be %q or %q, got %q", SetupFirstRunAuto, SetupFirstRunOff, c.Setup.FirstRun))
	}
	switch c.Setup.PrintLink {
	case "", SetupPrintLinkAuto, SetupPrintLinkAlways, SetupPrintLinkNever:
	default:
		errs = append(errs, fmt.Errorf("setup.print_link must be %q, %q or %q, got %q",
			SetupPrintLinkAuto, SetupPrintLinkAlways, SetupPrintLinkNever, c.Setup.PrintLink))
	}
	ttl, err := c.Setup.SecretTTLDuration()
	switch {
	case err != nil:
		errs = append(errs, err)
	case ttl < time.Minute:
		errs = append(errs, errors.New("setup.secret_ttl must be at least 1m"))
	case ttl > MaxSetupSecretTTL:
		errs = append(errs, fmt.Errorf("setup.secret_ttl must be at most %s", MaxSetupSecretTTL))
	}
	if c.Setup.FirstRunEnabled() && strings.TrimSpace(c.Setup.LinkFile) == "" {
		errs = append(errs, errors.New("setup.link_file must not be empty while setup.first_run is auto"))
	}
	return errs
}

// DefaultAuthSessionSecretFile is where the shared browser-session secret lives
// when auth.session_secret_file is not set.
const DefaultAuthSessionSecretFile = "data/auth/session.secret" // #nosec G101 -- a file path, not a credential (CWE-798)

// SessionSecretBesideCAName is the file name the shared browser-session secret
// takes when it is placed beside the issuing CA certificate file.
const SessionSecretBesideCAName = "session.secret" // #nosec G101 -- a file name, not a credential (CWE-798)

// EffectiveAuthSessionSecretFile returns the file the shared browser-session
// secret is read from or created in. An explicitly configured
// auth.session_secret_file always wins. While it is left at its built-in default
// (a path relative to the working directory) and the deployment has moved its
// issuing CA certificate file elsewhere, the secret goes beside that file
// instead: the control plane already owns that directory and writes state there,
// so a process whose working directory is read-only (a container root
// filesystem, a service account's home) does not need a second state location
// just for sessions. A deployment that moves no state path keeps the built-in
// default.
func (c Config) EffectiveAuthSessionSecretFile() string {
	configured := strings.TrimSpace(c.Auth.SessionSecretFile)
	if configured != "" && configured != DefaultAuthSessionSecretFile {
		return configured
	}
	ca := strings.TrimSpace(c.CA.CertFile)
	if ca != "" && ca != Default().CA.CertFile {
		return filepath.Join(filepath.Dir(ca), SessionSecretBesideCAName)
	}
	if configured == "" {
		return DefaultAuthSessionSecretFile
	}
	return configured
}

// shareSessionSecret gives an enabled sign-in method that names no session secret
// the one local sign-in uses. Every replica already shares that file, and adding
// single sign-on to a running installation then signs nobody out.
func (c *Config) shareSessionSecret() {
	for _, method := range []struct {
		enabled bool
		file    *string
	}{
		{c.Auth.OIDC.Enabled, &c.Auth.OIDC.SessionSecretFile},
		{c.Auth.SAML.Enabled, &c.Auth.SAML.SessionSecretFile},
		{c.Auth.LDAP.Enabled, &c.Auth.LDAP.SessionSecretFile},
		{c.Auth.Kerberos.Enabled, &c.Auth.Kerberos.SessionSecretFile},
		{c.Auth.NTLM.Enabled, &c.Auth.NTLM.SessionSecretFile},
	} {
		if method.enabled && strings.TrimSpace(*method.file) == "" {
			*method.file = c.EffectiveAuthSessionSecretFile()
		}
	}
}

// DefaultLocalMaxConcurrentHashes bounds concurrent Argon2id hashing for local
// sign-in: each hash holds 64 MiB, so the default is a 256 MiB ceiling.
const DefaultLocalMaxConcurrentHashes = 4

// AuthLocal configures the local passphrase sign-in (the first administrator's
// way in on an install without an identity provider).
type AuthLocal struct {
	// Enabled turns the local sign-in and the first-administrator claim on. It
	// defaults to true.
	Enabled bool `json:"enabled"`
	// MaxConcurrentHashes bounds concurrent Argon2id hashing; over it a sign-in
	// answers 429 at once. Zero uses DefaultLocalMaxConcurrentHashes.
	MaxConcurrentHashes int `json:"max_concurrent_hashes,omitempty"`
}

func defaultAuthLocal() AuthLocal {
	return AuthLocal{Enabled: true, MaxConcurrentHashes: DefaultLocalMaxConcurrentHashes}
}

func validateAuthLocalConfig(c *Config) []error {
	var errs []error
	if n := c.Auth.Local.MaxConcurrentHashes; n < 0 || n > 64 {
		errs = append(errs, fmt.Errorf("auth.local.max_concurrent_hashes must be between 0 and 64, got %d", n))
	}
	if c.Auth.Local.Enabled && strings.TrimSpace(c.Auth.SessionSecretFile) == "" && !c.Auth.IdentityProviderConfigured() {
		errs = append(errs, errors.New("auth.session_secret_file must not be empty while auth.local.enabled is true"))
	}
	return errs
}

// PublicOrigin is a parsed server.public_origin.
type PublicOrigin struct {
	Scheme string // "http" or "https"
	Host   string // host or host:port exactly as configured, lower case
}

// String renders scheme://host[:port].
func (o PublicOrigin) String() string { return o.Scheme + "://" + o.Host }

// ParsePublicOrigin validates server.public_origin. The empty string is valid
// and yields the zero value.
func ParsePublicOrigin(raw string) (PublicOrigin, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return PublicOrigin{}, nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" {
		return PublicOrigin{}, fmt.Errorf("server.public_origin %q must be scheme://host[:port] with http or https and no path", raw)
	}
	return PublicOrigin{Scheme: u.Scheme, Host: strings.ToLower(u.Host)}, nil
}
