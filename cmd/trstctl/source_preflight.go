// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/dbdsn"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/netsec"
)

// Match the live Kubernetes transport's static endpoint policy. DNS resolution
// and the check of each actual connection still belong to the guarded dialer.
func kubernetesSourceAddress(s config.DynamicSecretProviderConfig) bool {
	if s.AllowInsecureLoopback && netsec.IsInsecureLoopbackHTTPURL(s.Endpoint) {
		return true
	}
	opts := netsec.SafeClientOptions{}
	if s.AllowPrivate {
		for _, raw := range s.PrivateEgressCIDRs {
			prefix, err := netsec.ParseEgressAllowPrefix(raw)
			if err != nil {
				return false
			}
			opts.AllowPrivateCIDRs = append(opts.AllowPrivateCIDRs, prefix)
		}
		if len(opts.AllowPrivateCIDRs) == 0 {
			return false
		}
	}
	if netsec.ValidatePublicHTTPSURLWithOptions(s.Endpoint, opts) != nil {
		return false
	}
	// A localhost hostname is known to target loopback even without a DNS lookup.
	u, err := url.Parse(s.Endpoint)
	if err != nil {
		return false
	}
	if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "localhost") {
		for _, prefix := range opts.AllowPrivateCIDRs {
			if prefix.Contains(netip.MustParseAddr("127.0.0.1")) || prefix.Contains(netip.IPv6Loopback()) {
				return true
			}
		}
		return false
	}
	return true
}

// An offline check can catch unfinished setup and bad mounts. It must
// never resolve tenant secrets, contact a provider or print a credential. It
// reads a database connection string file only to check the options in it.
// Live issuance rechecks custody when opening each file.
func checkSourceSetup(sources []config.DynamicSecretProviderConfig) error {
	var problems []error
	for i, s := range sources {
		report := func(field, reason string) {
			problems = append(problems, fmt.Errorf("secret_integrations.dynamic_providers[%d].%s: %s", i, field, reason))
		}
		placeholder := func(field string) { report(field, "replace the setup placeholder with the intended setting") }
		if s.Database == "REPLACE_DATABASE" {
			placeholder("database")
		}
		if s.Schema == "REPLACE_SCHEMA" {
			placeholder("schema")
		}
		if s.AccountHost == "REPLACE-CLIENT-IP" {
			placeholder("account_host")
		}
		if s.RedisTLSServerName == "REPLACE_HOST" {
			placeholder("redis_tls_server_name")
		}
		if s.Type == "kubernetes" && !kubernetesSourceAddress(s) {
			report("endpoint", "Kubernetes API blocked by the network policy. Verify the endpoint, allow_private_endpoint and private_egress_cidrs for the intended API server")
		}
		if s.KubernetesAudience == "REPLACE_AUDIENCE" {
			placeholder("kubernetes_audience")
		}
		if u, err := url.Parse(s.Endpoint); err == nil && strings.EqualFold(u.Hostname(), "REPLACE_HOST") {
			placeholder("endpoint")
		}
		if host, _, _ := net.SplitHostPort(s.Addr); strings.EqualFold(host, "REPLACE_HOST") {
			placeholder("addr")
		}
		for _, role := range s.RedisACLRoles {
			if slices.Contains(role.KeyPrefixes, "REPLACE_PREFIX:") {
				placeholder("redis_acl_roles")
				break
			}
		}

		checkDatabaseConnectionString(s, report)

		// Visit every file reference in the provider schema, including optional
		// TLS roots and revocation credentials. Use only static tag names in errors.
		fields := reflect.ValueOf(s)
		for j := 0; j < fields.NumField(); j++ {
			field := fields.Field(j)
			if field.Kind() != reflect.String {
				continue
			}
			name, _, _ := strings.Cut(fields.Type().Field(j).Tag.Get("json"), ",")
			if !strings.HasSuffix(name, "_ref") {
				continue
			}
			raw, ok := strings.CutPrefix(strings.TrimSpace(field.String()), "file:")
			if !ok {
				continue
			}
			path := strings.TrimSpace(raw)
			if strings.HasPrefix(filepath.ToSlash(strings.TrimPrefix(path, filepath.VolumeName(path))), "/REPLACE/") {
				placeholder(name)
				continue
			}
			info, err := os.Lstat(path)
			switch {
			case errors.Is(err, os.ErrNotExist):
				report(name, "credential file is missing. Mount it for the service account before restarting")
			case err != nil:
				report(name, "cannot inspect the credential file. Check access as the service account")
			case !info.Mode().IsRegular():
				report(name, "use a regular credential file. Directories and symbolic links are unsupported")
			case info.Size() == 0:
				report(name, "credential file is empty")
			case secretfile.CheckDestination(path) != nil:
				report(name, "check file ownership, private permissions and parent directories as the service account")
			}
		}
	}
	return errors.Join(problems...)
}

// databaseTarget reads the connection string file of one database source the way
// the server reads it. The caller wipes the target.
func databaseTarget(s config.DynamicSecretProviderConfig) (dbdsn.Target, error) {
	path, ok := strings.CutPrefix(strings.TrimSpace(s.AdminDSNRef), "file:")
	if !ok || !dbdsn.IsDriver(s.Type) {
		return dbdsn.Target{}, errNoConnectionStringFile
	}
	content, err := secretfile.LoadBounded(strings.TrimSpace(path), dbdsn.MaxBytes)
	if err != nil {
		return dbdsn.Target{}, errNoConnectionStringFile // The file checks name a missing or unreadable file.
	}
	defer secret.Wipe(content)
	line := bytes.TrimSuffix(bytes.TrimSuffix(content, []byte("\n")), []byte("\r"))
	return dbdsn.Parse(s.Type, line, dbdsn.Admin)
}

var errNoConnectionStringFile = errors.New("this source has no readable connection string file")

// checkDatabaseConnectionString refuses a connection string file that the server
// can never use: a setting it does not accept, or a CA file that it would not
// read. The rules are those of databaseTrust in the server. It never prints a
// value of the string.
func checkDatabaseConnectionString(s config.DynamicSecretProviderConfig, report func(field, reason string)) {
	target, err := databaseTarget(s)
	if errors.Is(err, dbdsn.ErrOption) {
		report("admin_dsn_ref", "the connection string has a setting that the server does not accept for this sign-in, or the same setting twice. Remove it and keep host, port, user, password, database and sslmode")
	}
	if err != nil {
		return
	}
	defer target.Wipe()
	tlsCA := strings.TrimSpace(s.TLSCARef) != ""
	switch {
	case target.CAFile != "" && tlsCA:
		report("tls_ca_ref", "the connection string names a CA file as well (sslrootcert in PostgreSQL). Keep tls_ca_ref and remove that option from the connection string")
	case target.SystemRoots && tlsCA:
		report("tls_ca_ref", "the connection string asks for the system's CAs with sslrootcert=system. Keep that or tls_ca_ref, not both")
	case target.CAFile != "" && s.DatabaseCAFileRoot == "":
		report("tls_ca_ref", "the connection string names a CA file (sslrootcert in PostgreSQL), and the server does not read it from there. Remove that option and set tls_ca_ref to file:/absolute/path/to/ca.pem, with tls_server_name when the certificate has another name than the host")
	case target.CAFile != "" && !insideFolder(s.DatabaseCAFileRoot, target.CAFile):
		report("database_ca_file_root", "the CA file that the connection string names is not in this folder")
	}
}

func insideFolder(folder, file string) bool {
	if filepath.IsAbs(file) {
		relative, err := filepath.Rel(folder, file)
		if err != nil {
			return false
		}
		file = relative
	}
	return filepath.IsLocal(file)
}

// databaseHostTimeout bounds the name lookup of one host.
const databaseHostTimeout = 3 * time.Second

// databaseHostNotices names each database host that has no address on this machine
// now. It is a notice and not a refusal: the check may run before the database has
// started, or on another machine than the server.
func databaseHostNotices(ctx context.Context, sources []config.DynamicSecretProviderConfig, lookup func(context.Context, string) ([]string, error)) []string {
	var notices []string
	for _, s := range sources {
		target, err := databaseTarget(s)
		if err != nil {
			continue
		}
		hosts, srv := target.Hosts, target.SRV
		target.Wipe()
		if srv {
			continue
		}
		for _, address := range hosts {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			if net.ParseIP(host) != nil || strings.HasPrefix(host, "/") {
				continue
			}
			one, cancel := context.WithTimeout(ctx, databaseHostTimeout)
			_, err = lookup(one, host)
			cancel()
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				notices = append(notices, fmt.Sprintf("the database host %q of source %q has no address on this machine now. Check the name in its connection string, unless the database starts later or the server runs elsewhere", host, s.ID))
			}
		}
	}
	return notices
}
