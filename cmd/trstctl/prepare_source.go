// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/redisacl"
)

const prepareSourceUsage = "trstctl prepare-source --tenant TENANT --type TYPE --id SOURCE [--enable-api] [--allow-static-rotation]"

var sourceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}$`)

func sourceArguments(args []string, out io.Writer) (config.DynamicSecretProviderConfig, bool, error) {
	var p config.DynamicSecretProviderConfig
	f := flag.NewFlagSet("prepare-source", flag.ContinueOnError)
	// Keep arbitrary flag contents out of error reports.
	f.SetOutput(io.Discard)
	f.StringVar(&p.ID, "id", "", "")
	f.StringVar(&p.Type, "type", "", "")
	f.StringVar(&p.TenantID, "tenant", "", "")
	f.BoolVar(&p.AllowStaticRotation, "allow-static-rotation", false, "")
	enable := f.Bool("enable-api", false, "")
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if _, err := fmt.Fprintln(out, prepareSourceUsage); err != nil {
				return p, false, err
			}
			if _, err := fmt.Fprintln(out, "Prepare a private candidate file for a postgresql, mysql, mongodb, redis or kubernetes reader. Run as the service account. Use the current TRSTCTL_CONFIG_FILE or specify the file when prompted. At the output path prompt, type add for another temporary reader in the same tenant. The command never contacts a provider or changes the running service."); err != nil {
				return p, false, err
			}
			if _, err := fmt.Fprintln(out, "--enable-api enables the store installation-wide. --allow-static-rotation lets a database reader issue long-lived credentials. Use only with approval."); err != nil {
				return p, false, err
			}
			return p, false, flag.ErrHelp
		}
		return p, false, errors.New(prepareSourceUsage)
	}
	if f.NArg() != 0 {
		return p, false, errors.New(prepareSourceUsage)
	}
	if err := setReaderDefaults(&p); err != nil {
		return p, false, err
	}
	return p, *enable, nil
}

func setReaderDefaults(p *config.DynamicSecretProviderConfig) error {
	if !sourceName.MatchString(p.ID) || !sourceName.MatchString(p.TenantID) {
		return errors.New(prepareSourceUsage)
	}
	p.AllowedRoles = []string{"reader"}
	p.MaxTTL = "15m"
	switch p.Type {
	case "postgresql", "mysql", "mongodb":
	case "kubernetes":
		p.MaxTTL = "30m"
	case "redis":
	default:
		return errors.New("choose postgresql, mysql, mongodb, redis or kubernetes")
	}
	if p.AllowStaticRotation && !config.StaticRotationProviderTypes[p.Type] {
		return errors.New("stored rotation requires a supported database type")
	}
	return nil
}

type sourcePrompt struct {
	input  *bufio.Scanner
	output io.Writer
	err    error
}

func (q *sourcePrompt) say(format string, args ...any) {
	if q.err == nil {
		_, q.err = fmt.Fprintf(q.output, format, args...)
	}
}

func (q *sourcePrompt) ask(label string, optional bool) string {
	if q.err != nil {
		return ""
	}
	q.say("%s > ", label)
	if q.err != nil {
		return ""
	}
	if !q.input.Scan() {
		q.err = errors.New("setup cancelled or input too long. No proposal saved")
		return ""
	}
	s := strings.TrimSpace(q.input.Text())
	if (s == "" && !optional) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		q.err = errors.New("enter a single value for " + label)
		return ""
	}
	return s
}

func (q *sourcePrompt) file(label string, optional bool) string {
	path := q.ask(label, optional)
	if q.err != nil || path == "" {
		return ""
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		q.err = errors.New("enter a clean absolute file path, never a credential value")
		return ""
	}
	return "file:" + path
}

// Require an explicit choice even for a literal private IP. For DNS names the
// administrator supplies the approved addresses. Never resolve a name at setup
// or authorize a network from an address inferred from the endpoint.
func (q *sourcePrompt) kubernetesAddresses(p *config.DynamicSecretProviderConfig, host string) {
	input := q.ask("Approved private API server IPs, separated by commas (press Enter for a public server)", true)
	if q.err != nil {
		return
	}
	literal, err := netip.ParseAddr(host)
	if input == "" {
		if !kubernetesSourceAddress(*p) || netsec.IsLoopbackHost(host) {
			q.err = errors.New("this Kubernetes endpoint needs explicit private access. Confirm the exact API server IP with the cluster administrator")
		}
		return
	}
	seen := make(map[netip.Addr]bool)
	for _, raw := range strings.Split(input, ",") {
		addr, parseErr := netip.ParseAddr(strings.TrimSpace(raw))
		if parseErr != nil || addr.Zone() != "" {
			q.err = errors.New("enter only individual private Kubernetes API IPs without a network prefix or zone")
			return
		}
		addr = addr.Unmap()
		if seen[addr] || (!addr.IsPrivate() && !addr.IsLoopback()) || (err == nil && addr != literal.Unmap()) {
			q.err = errors.New("use distinct private IPs for this Kubernetes API only. An IP in the URL must match exactly")
			return
		}
		seen[addr] = true
		prefix := netip.PrefixFrom(addr, addr.BitLen())
		opts := netsec.SafeClientOptions{AllowPrivateCIDRs: []netip.Prefix{prefix}}
		if netsec.ValidatePublicHTTPSURLWithOptions("https://"+net.JoinHostPort(addr.String(), "443"), opts) != nil {
			q.err = errors.New("the outbound network policy forbids this Kubernetes API address")
			return
		}
		p.PrivateEgressCIDRs = append(p.PrivateEgressCIDRs, prefix.String())
	}
	p.AllowPrivate = true
	q.say("Private access for this Kubernetes source is limited to %d approved IP addresses. TLS verification remains required.\n", len(seen))
}

func (q *sourcePrompt) populate(p *config.DynamicSecretProviderConfig) {
	p.SecretEnvironment = q.ask("Restricted project/environment, or press Enter for tenant scope", true)
	switch p.Type {
	case "postgresql", "mysql", "mongodb":
		p.Database = q.ask("Database", false)
		if p.Type == "postgresql" {
			p.Schema = q.ask("Schema permitted for reads", false)
		}
		if p.Type == "mysql" {
			p.Addr = q.ask("Server host:port", false)
			p.AccountHost = q.ask("Permitted client IP or exact host name", false)
		}
		p.AdminDSNRef = q.file("Absolute path to the connection file", false)
		p.TLSCARef = q.file("Private CA file, or press Enter for system roots", true)
	case "redis":
		p.Addr = q.ask("Server host:port", false)
		p.RedisTLSServerName = q.ask("Server name on the TLS certificate", false)
		prefix := q.ask("Key prefix the reader may get", false)
		p.RedisACLRoles = map[string]redisacl.Role{"reader": {KeyPrefixes: []string{prefix}, Commands: []string{"get"}}}
		p.PasswordRef = q.file("Absolute path to the Redis password file", false)
		p.RedisTLSCARef = q.file("Absolute path to the Redis CA file", false)
	case "kubernetes":
		p.Endpoint = q.ask("HTTPS URL of the Kubernetes API", false)
		if q.err != nil {
			return
		}
		u, err := url.Parse(p.Endpoint)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" && u.Path != "/" || strings.Contains(u.Hostname(), "%") {
			q.err = errors.New("use an HTTPS API origin without credentials, path or query")
			return
		}
		if u.Port() != "" || strings.HasSuffix(u.Host, ":") {
			port, portErr := strconv.ParseUint(u.Port(), 10, 16)
			if portErr != nil || port == 0 {
				q.err = errors.New("enter a Kubernetes API port from 1 to 65535")
				return
			}
		}
		q.kubernetesAddresses(p, u.Hostname())
		p.Namespace = q.ask("Namespace for temporary service accounts", false)
		p.KubernetesAudience = q.ask("Token audience", false)
		role := q.ask("Name of the existing namespace reader Role", false)
		p.RoleBindings = map[string]string{"reader": "Role/" + role}
		p.BearerTokenRef = q.file("Absolute path to the issuer token file", false)
		p.KubernetesTLSCARef = q.file("Private CA file, or press Enter for system roots", true)
	}
	if p.Addr != "" && q.err == nil {
		host, port, err := net.SplitHostPort(p.Addr)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || portErr != nil || number == 0 || strings.ContainsAny(p.Addr, "@/?#") {
			q.err = errors.New("enter only the server host and port")
		}
	}
}

// Hold a fingerprint rather than the service configuration while a human
// is at the prompts. The original stays read-only. Check it again at save.
type sourceBase struct {
	path   string
	digest string
	// Only source IDs in the selected tenant are needed between prompts.
	existing map[string]bool
}

func (b sourceBase) read() ([]byte, error) {
	if b.path == "" {
		return []byte("{}"), nil
	}
	data, err := secretfile.LoadBounded(b.path, 16<<20)
	if err != nil {
		return nil, errors.New("cannot read the current configuration. Use a private file up to 16 MiB owned by the service account in a protected directory")
	}
	if b.digest != "" && crypto.SHA256Hex(data) != b.digest {
		secret.Wipe(data)
		return nil, errors.New("the service configuration changed during review. Run setup again with the new settings")
	}
	return data, nil
}

func (q *sourcePrompt) base(path string, p config.DynamicSecretProviderConfig) (sourceBase, error) {
	if path == "" {
		path = q.ask("Absolute path to the current service configuration, or type new only if the service uses no file", false)
		if q.err != nil {
			return sourceBase{}, q.err
		}
		if path == "new" {
			return sourceBase{}, nil
		}
	} else {
		q.say("Using the current TRSTCTL_CONFIG_FILE. Stop if this shell differs from the service.\n")
		if q.err != nil {
			return sourceBase{}, q.err
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return sourceBase{}, errors.New("use a clean absolute path to the service configuration")
	}
	b := sourceBase{path: path}
	data, err := b.read()
	if err != nil {
		return sourceBase{}, err
	}
	defer secret.Wipe(data)
	current, err := config.Parse(data)
	if err != nil {
		return sourceBase{}, errors.New("check the current configuration with trstctl --check-config before adding a source")
	}
	b.existing = make(map[string]bool)
	for _, old := range current.SecretIntegrations.DynamicProviders {
		if strings.TrimSpace(old.TenantID) == p.TenantID {
			b.existing[strings.TrimSpace(old.ID)] = true
		}
	}
	if b.existing[p.ID] {
		return sourceBase{}, errors.New("this tenant already has that source ID. Check the running source or choose a new ID")
	}
	b.digest = crypto.SHA256Hex(data)
	return b, nil
}

// An empty destination is a preview. Regenerate and recheck file custody
// after confirmation so no private bytes need to survive the review.
func (b sourceBase) plan(readers []config.DynamicSecretProviderConfig, enable bool, getenv func(string) string, dest string) (int, error) {
	data, err := b.read()
	if err != nil {
		return 0, err
	}
	defer secret.Wipe(data)
	plan, cfg, err := config.PrepareSources(data, readers, enable, getenv)
	if err != nil {
		return 0, err
	}
	defer secret.Wipe(plan)
	if len(plan) > 16<<20 {
		return 0, errors.New("the proposed service configuration exceeds 16 MiB. No proposal saved")
	}
	if err := checkSourceSetup(cfg.SecretIntegrations.DynamicProviders); err != nil {
		return 0, err
	}
	if dest != "" {
		if err := secretfile.Create(dest, plan); err != nil {
			return 0, errors.New("could not create the private proposal. Inspect the destination before retrying and discard any incomplete file")
		}
	}
	return len(cfg.SecretIntegrations.DynamicProviders), nil
}

func prepareSource(args []string, getenv func(string) string, in io.Reader, out io.Writer) error {
	p, enable, err := sourceArguments(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	q := sourcePrompt{input: bufio.NewScanner(in), output: out}
	q.input.Buffer(make([]byte, 4096), 8192)
	q.say("Prepare a separate configuration as the service account. Enter file paths only for credentials. Never paste a password, token or connection string.\n")
	if q.err != nil {
		return q.err
	}
	base, err := q.base(getenv("TRSTCTL_CONFIG_FILE"), p)
	if err != nil {
		return err
	}
	if enable {
		q.say("This proposal enables the secret store across the installation.\n")
	}
	var readers []config.DynamicSecretProviderConfig
	var dest string
	for {
		q.say("Add %s reader %s in tenant %s. Maximum temporary lifetime %s.\n", p.Type, p.ID, p.TenantID, p.MaxTTL)
		if p.AllowStaticRotation {
			q.say("This proposal also allows issuing long-lived stored credentials for %s. The temporary lifetime does not apply to them.\n", p.ID)
		}
		q.populate(&p)
		if q.err != nil {
			return q.err
		}
		readers = append(readers, p)
		count, err := base.plan(readers, enable, getenv, "")
		if err != nil {
			return err
		}
		if p.SecretEnvironment == "" {
			q.say("Tenant scope selected. There is no project or environment restriction on this source.\n")
		} else {
			q.say("Restricted to %s.\n", p.SecretEnvironment)
		}
		q.say("Offline source checks passed. The proposal contains the full service configuration. Total configured sources after this change = %d. No provider has been contacted.\n", count)
		dest = q.ask("Absolute path for a new private proposal file, or type add for another temporary reader in this tenant", false)
		if q.err != nil {
			return q.err
		}
		if dest != "add" {
			break
		}
		// Never carry an issuer, address exception, scope or static grant from the
		// previous source. Each additional reader starts with its own settings.
		p = config.DynamicSecretProviderConfig{TenantID: p.TenantID}
		p.Type = q.ask("Source type (postgresql, mysql, mongodb, redis or kubernetes)", false)
		p.ID = q.ask("New source ID", false)
		if q.err != nil {
			return q.err
		}
		if err := setReaderDefaults(&p); err != nil {
			return err
		}
		if base.existing[p.ID] || slices.ContainsFunc(readers, func(added config.DynamicSecretProviderConfig) bool { return added.ID == p.ID }) {
			return errors.New("this tenant already has that source ID in the configuration or proposal. Choose a new ID")
		}
	}
	if !filepath.IsAbs(dest) || filepath.Clean(dest) != dest {
		return errors.New("choose a clean absolute path for the new file")
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose an unused proposal path in a private directory")
	}
	q.say("Review the additions for tenant %s. The service will keep using its current settings until you deploy the checked file.\n", p.TenantID)
	for _, r := range readers {
		scope := "tenant"
		if r.SecretEnvironment != "" {
			scope = "project/environment " + r.SecretEnvironment
		}
		grant := "temporary access only"
		if r.AllowStaticRotation {
			grant = "temporary and long-lived credentials"
		}
		q.say("  %s (%s), %s, temporary limit %s, %s\n", r.ID, r.Type, scope, r.MaxTTL, grant)
	}
	decision := q.ask("Type save to write only the proposal", false)
	if q.err != nil {
		return q.err
	}
	if decision != "save" {
		return errors.New("setup cancelled. No proposal saved")
	}
	if _, err := base.plan(readers, enable, getenv, dest); err != nil {
		return err
	}
	q.say("Saved the private proposal. The service is unchanged. Set TRSTCTL_CONFIG_FILE to the proposal and run trstctl --check-config with the service environment before restart. Keep the original for rollback. Restart once on the same storage. Confirm the previous sources remain available. For each new source, issue a short lease, test a permitted read and verify that revocation ends access.\n")
	if q.err != nil {
		return fmt.Errorf("the proposal was saved but the final instructions could not be displayed: %w", q.err)
	}
	return nil
}
