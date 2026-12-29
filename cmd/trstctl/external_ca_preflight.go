// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/crypto/secretfile"
	"trstctl.com/trstctl/internal/netsec"
)

// Check only local inputs. Constructing a CA driver here can sign in to a
// provider, open the signer, or execute a customer program. Report static field
// names and row indexes, never provider errors, paths, URLs, or credential data.
func checkExternalCASetup(issuers []config.ExternalCAConfig, expected []string) error {
	loaded := make(map[string]bool, len(issuers))
	var problems []error
	for i, item := range issuers {
		loaded[item.ID] = true
		report := func(field, problem string) {
			problems = append(problems, fmt.Errorf("external_cas[%d].%s: %s", i, field, problem))
		}
		check := func(field, ref string, binary bool) {
			if ref == "" {
				return
			}
			path, ok := strings.CutPrefix(strings.TrimSpace(ref), "file:")
			if !ok || !usableIssuerCredential(path, binary) {
				report(field, "expected a nonempty, readable private credential file. Check the mount, owner and permissions as the service account")
			}
		}
		check("bearer_token_ref", item.BearerTokenRef, false)
		check("secret_access_key_ref", item.SecretAccessKeyRef, false)
		check("session_token_ref", item.SessionTokenRef, false)
		check("api_key_ref", item.APIKeyRef, false)
		check("api_secret_ref", item.APISecretRef, false)
		check("password_ref", item.PasswordRef, false)
		check("kerberos_keytab_ref", item.KerberosKeytabRef, true)
		check("eab_hmac_key_ref", item.EABHMACKeyRef, false)
		check("provisioner_key_ref", item.ProvisionerKeyRef, false)
		check("access_token_ref", item.AccessTokenRef, false)
		for _, ref := range item.EnvRefs {
			check("env_refs", ref, false)
		}
		// managed_key_ref is an opaque signer handle. Never open it as a file.
		if item.CACertFile != "" && !usableIssuerBundle(item.CACertFile) {
			report("ca_cert_file", "check the mounted issuer certificate chain and its PEM format")
		}
		if item.Type == "shellca" || item.Type == "azurekv" {
			continue
		}
		n := item.Network
		endpoint, field := item.Endpoint, "endpoint"
		if item.Type == "letsencrypt" && item.DirectoryURL != "" {
			endpoint, field = item.DirectoryURL, "directory_url"
		}
		if !n.AllowInsecureHTTP {
			prefixes, err := n.PrivatePrefixes()
			if err != nil || netsec.ValidatePublicHTTPSURLWithOptions(endpoint, netsec.SafeClientOptions{AllowPrivateCIDRs: prefixes}) != nil {
				report(field, "verify the HTTPS address and private network policy for the intended CA")
			}
		}
		if n.RootCAFile != "" && !usableIssuerBundle(n.RootCAFile) {
			report("network.root_ca_file", "expected a readable PEM trust bundle. Check the mounted server CA certificate")
		}
		if n.ClientCertFile != "" {
			if !boundedIssuerFile(n.ClientCertFile) {
				report("network.client_cert_file", "check the mounted client certificate")
				continue
			}
			if !boundedIssuerFile(n.ClientKeyFile) {
				report("network.client_key_file", "check the mounted client key")
				continue
			}
			identity, err := mtls.LoadAgentIdentity("external-ca-client", n.ClientKeyFile, n.ClientCertFile)
			if err != nil {
				report("network.client_cert_file", "check the client certificate, matching client_key_file and private key permissions")
				continue
			}
			identity.Destroy()
		}
	}
	for _, id := range expected {
		if !loaded[id] {
			problems = append(problems, fmt.Errorf("expected external CA %q is missing. Set TRSTCTL_CONFIG_FILE to the service configuration and check the exact registry ID", id))
		}
	}
	return errors.Join(problems...)
}

// Apply the same custody checks as the runtime and discard each credential
// immediately. The offline check cannot establish whether a token is authorized.
func usableIssuerCredential(path string, binary bool) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 16<<20 {
		return false
	}
	buffer, err := secretfile.LoadProtectedExact(path, int(info.Size()))
	if err != nil {
		return false
	}
	defer buffer.Destroy()
	return binary || len(bytes.TrimRight(buffer.Bytes(), "\r\n")) > 0
}

const maxIssuerFileSize = 4 << 20

func boundedIssuerFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxIssuerFileSize
}

func usableIssuerBundle(path string) bool {
	// Mounted public bundles may use symlinks. Resolve them first, then
	// constrain the open to the selected directory and match the file identity.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	before, err := os.Stat(resolved)
	if err != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > maxIssuerFileSize {
		return false
	}
	file, err := os.OpenInRoot(filepath.Dir(resolved), filepath.Base(resolved))
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return false
	}
	pem, err := secret.ReadBounded(file, maxIssuerFileSize+1)
	if err != nil {
		return false
	}
	defer secret.Wipe(pem)
	if len(pem) > maxIssuerFileSize {
		return false
	}
	_, err = mtls.HTTPTransport(pem)
	return err == nil
}
