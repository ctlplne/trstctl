// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
)

const (
	// DefaultServerName is the name in the authority's certificate. The control
	// plane verifies it whatever address it dials.
	DefaultServerName = "trstctl-authority"
	// ControlPlaneDir holds what init makes for the control plane.
	ControlPlaneDir = "control-plane"

	tlsDir         = "tls"
	tlsLifetime    = 2 * 365 * 24 * time.Hour
	tlsWarnBefore  = 60 * 24 * time.Hour
	firstStartSpan = 24 * time.Hour
)

// ServerTLS is the authority's side of the channel, from dir.
func ServerTLS(dir string) (mtls.SignerPeerConfig, error) {
	return ServerTLSFrom(filepath.Join(dir, tlsDir))
}

// ServerTLSFrom is ServerTLS from the certificate folder itself.
func ServerTLSFrom(folder string) (mtls.SignerPeerConfig, error) {
	return peerConfig(folder, "authority.crt", "authority.key")
}

// ControlPlaneTLS is the control plane's side, from the folder init wrote.
func ControlPlaneTLS(folder string) (mtls.SignerPeerConfig, error) {
	return peerConfig(folder, "client.crt", "client.key")
}

func peerConfig(folder, cert, key string) (mtls.SignerPeerConfig, error) {
	pin, err := os.ReadFile(filepath.Join(folder, "peer-pin")) // #nosec G304 -- the operator's authority folder (CWE-22)
	if err != nil {
		return mtls.SignerPeerConfig{}, err
	}
	return mtls.SignerPeerConfig{
		CertFile: filepath.Join(folder, cert), KeyFile: filepath.Join(folder, key),
		PeerCAFile: filepath.Join(folder, "ca.pem"), PeerPinHex: strings.TrimSpace(string(pin)),
	}, nil
}

// InitOptions configures Init.
type InitOptions struct {
	Dir string
	// Address is the host:port the control plane will dial.
	Address string
	// TLSOnly makes new certificates for both sides and changes nothing else.
	TLSOnly bool
	Now     time.Time
}

// Init makes an authority's directory: the channel's certificates, the log's
// key and a first rule file that only watches. It keeps what is already there,
// except certificates when TLSOnly is set.
func Init(options InitOptions) error {
	for _, folder := range []string{"", "secret", tlsDir, ControlPlaneDir, StateDir} {
		if err := os.MkdirAll(filepath.Join(options.Dir, folder), 0o700); err != nil {
			return err
		}
	}
	_, err := os.Stat(filepath.Join(options.Dir, tlsDir, "authority.key"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if options.TLSOnly || err != nil {
		if err := writeChannel(options); err != nil {
			return err
		}
	}
	if options.TLSOnly {
		return nil
	}
	if err := createLogKey(filepath.Join(options.Dir, StateDir)); err != nil {
		return err
	}
	rules := filepath.Join(options.Dir, RulesFile)
	if _, err := os.Stat(rules); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.WriteFile(rules, []byte(StarterRules(options.Now)), 0o600)
}

func writeChannel(options InitOptions) error {
	pair, err := mtls.GenerateApprovalAuthorityPeerPEM(DefaultServerName, tlsLifetime)
	if err != nil {
		return err
	}
	defer pair.Wipe()
	server, client := filepath.Join(options.Dir, tlsDir), filepath.Join(options.Dir, ControlPlaneDir)
	address := options.Address
	if address == "" {
		address = "AUTHORITY-HOST:9450"
	}
	settings := fmt.Sprintf("# Settings for the control plane. Adjust the folder to where you put these files.\n"+
		"TRSTCTL_SIGNER_AUTHORITY_ADDRESSES=%s\n"+
		"TRSTCTL_SIGNER_AUTHORITY_CERT_FILE=/etc/trstctl/authority-client/client.crt\n"+
		"TRSTCTL_SIGNER_AUTHORITY_KEY_FILE=/etc/trstctl/authority-client/client.key\n"+
		"TRSTCTL_SIGNER_AUTHORITY_CA_FILE=/etc/trstctl/authority-client/ca.pem\n"+
		"TRSTCTL_SIGNER_AUTHORITY_PIN=%s\n", address, pair.SignerPinHex)
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{filepath.Join(server, "ca.pem"), pair.CA, 0o644},
		{filepath.Join(server, "authority.crt"), pair.SignerCert, 0o644},
		{filepath.Join(server, "authority.key"), pair.SignerKey, 0o600},
		{filepath.Join(server, "peer-pin"), []byte(pair.ControlPlanePinHex + "\n"), 0o644},
		{filepath.Join(client, "ca.pem"), pair.CA, 0o644},
		{filepath.Join(client, "client.crt"), pair.ControlPlaneCert, 0o644},
		{filepath.Join(client, "client.key"), pair.ControlPlaneKey, 0o600},
		{filepath.Join(client, "peer-pin"), []byte(pair.SignerPinHex + "\n"), 0o644},
		{filepath.Join(client, "settings.env"), []byte(settings), 0o644},
	}
	for _, file := range files {
		if err := os.WriteFile(file.path, file.data, file.mode); err != nil {
			return err
		}
		if err := os.Chmod(file.path, file.mode); err != nil {
			return err
		}
	}
	return nil
}

// StarterRules is the rule file of a new authority. It watches: it refuses
// nothing until a person has written the rules and set mode to enforce.
func StarterRules(now time.Time) string {
	return `# What the approval authority lets the signer sign. See docs/approval-authority.md.
version: 1
# watch: approve everything and log what would be refused. enforce: refuse.
mode: watch
# The person who checked these rules. enforce needs it.
reviewed_by: ""
# A new installation makes its own CA certificates once, without a person.
first_start:
  until: ` + now.Add(firstStartSpan).UTC().Format(time.RFC3339) + `
  self_signed_ca_keys: [issuing-ca, agent-ca, "spiffe-x509-ca-*"]
rules:
  - name: status responder of the issuing CA
    allow: status_responder
    keys: [issuing-ca]
    max_lifetime: 90d
    per_hour: 20
  - name: revocation lists
    allow: revocation_list
    keys: [issuing-ca]
    max_lifetime: 30d
    per_hour: 1000
  - name: status answers
    allow: status_answer
    keys: [issuing-ca]
    max_lifetime: 7d
  # Add one rule per kind of certificate you issue, for example:
  # - name: web servers
  #   allow: certificate
  #   keys: [issuing-ca]
  #   dns: ["*.apps.example.com"]
  #   usages: [server]
  #   max_lifetime: 90d
  #   per_hour: 200
`
}

// Check reports what is wrong with the directory, without changing it.
// Warnings do not stop the authority from working.
func Check(dir string, now time.Time) (rules Rules, warnings []string, err error) {
	data, err := os.ReadFile(filepath.Join(dir, RulesFile)) // #nosec G304 -- operator-named directory (CWE-22)
	if err != nil {
		return rules, nil, fmt.Errorf("rule file: %w", err)
	}
	if rules, err = ParseRules(data); err != nil {
		return rules, nil, err
	}
	secretPath := filepath.Join(dir, SecretFile)
	info, err := os.Stat(secretPath)
	if err != nil {
		return rules, nil, fmt.Errorf("authorization secret: %w", err)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return rules, nil, fmt.Errorf("authorization secret %s is readable by everybody (mode %04o)", secretPath, info.Mode().Perm())
	}
	server, err := ServerTLS(dir)
	if err != nil {
		return rules, nil, fmt.Errorf("certificates: %w", err)
	}
	for _, path := range []string{server.KeyFile, server.PeerCAFile} {
		if _, err := os.Stat(path); err != nil {
			return rules, nil, fmt.Errorf("certificates: %w", err)
		}
	}
	certificate, err := os.ReadFile(server.CertFile) // #nosec G304 -- the certificate in the operator's authority folder (CWE-22)
	if err != nil {
		return rules, nil, fmt.Errorf("certificates: %w", err)
	}
	until, err := mtls.CertNotAfterUnix(certificate)
	if err != nil {
		return rules, nil, fmt.Errorf("certificates: %w", err)
	}
	secret.Wipe(certificate)
	switch end := time.Unix(until, 0); {
	case !end.After(now):
		return rules, nil, fmt.Errorf("the authority's certificate ended on %s; run \"trstctl-authority init --tls-only\"", end.UTC().Format(time.DateOnly))
	case end.Sub(now) < tlsWarnBefore:
		warnings = append(warnings, "the certificates end on "+end.UTC().Format(time.DateOnly)+"; renew them with \"trstctl-authority init --tls-only\"")
	}
	if _, err := os.Stat(filepath.Join(dir, ControlPlaneDir, "client.key")); err == nil {
		warnings = append(warnings, "the control plane's key is still in "+filepath.Join(dir, ControlPlaneDir)+"; move that folder to the control plane and delete it here")
	}
	if rules.Mode == ModeWatch {
		warnings = append(warnings, "mode is watch: everything is approved")
	}
	if _, err := VerifyLog(filepath.Join(dir, StateDir), ""); err != nil {
		return rules, warnings, err
	}
	return rules, warnings, nil
}
