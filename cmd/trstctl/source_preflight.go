// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secretfile"
)

// An offline check can catch unfinished setup and bad mounts. It must
// never read credentials, resolve tenant secrets or contact a provider.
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
