// SPDX-License-Identifier: BUSL-1.1

// Package files deploys a renewed certificate to the files a service reads,
// for a service that has no connector of its own. The destination names where
// the certificate goes and, optionally, two actions of the host profile: one
// that tests the configuration and one that makes the service read the files.
// The names are labels; the commands behind them are the host owner's.
package files

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
)

// Paths says where the certificate goes, in PEM.
type Paths struct {
	// Cert receives the certificate followed by its intermediates.
	Cert string
	// Key receives the private key.
	Key string
	// Chain receives the intermediates alone.
	Chain string
	// Bundle receives the key, the certificate and the intermediates.
	Bundle string
}

// Connector writes a credential to the files of a destination.
type Connector struct {
	paths        Paths
	testAction   string
	reloadAction string
}

var _ connector.Connector = (*Connector)(nil)

// Option configures a Connector.
type Option func(*Connector)

// WithTestAction names the host profile action that tests the configuration
// before the service is told to read the new files.
func WithTestAction(name string) Option { return func(c *Connector) { c.testAction = name } }

// WithReloadAction names the host profile action that makes the service read
// the new files. Without it the service has to watch its files.
func WithReloadAction(name string) Option { return func(c *Connector) { c.reloadAction = name } }

// New returns a connector for the given paths.
func New(paths Paths, opts ...Option) *Connector {
	c := &Connector{paths: paths}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Name identifies the connector.
func (c *Connector) Name() string { return "files" }

// Validate refuses a destination that would lose the certificate or its key, or
// that would write two of them to one file.
func (c *Connector) Validate() error {
	p := c.paths
	if p.Cert == "" && p.Bundle == "" {
		return errors.New("files: set cert_path or bundle_path, the file that receives the certificate")
	}
	if p.Key == "" && p.Bundle == "" {
		return errors.New("files: set key_path or bundle_path: a renewal makes a new key, and the service needs it with the new certificate")
	}
	paths := c.all()
	slices.Sort(paths)
	if len(slices.Compact(paths)) != len(c.all()) {
		return errors.New("files: cert_path, key_path, chain_path and bundle_path must name different files")
	}
	for field, name := range map[string]string{"test_action": c.testAction, "reload_action": c.reloadAction} {
		if !connector.ValidActionName(name) {
			return fmt.Errorf("files: %s must be a host action name of at most 64 letters, digits, dots, underscores or hyphens", field)
		}
	}
	return nil
}

// all lists the configured paths.
func (c *Connector) all() []string {
	var out []string
	for _, p := range []string{c.paths.Cert, c.paths.Key, c.paths.Chain, c.paths.Bundle} {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// Capabilities grants writing in the folders of the configured paths, and
// running an action only when the destination names one.
func (c *Connector) Capabilities() pluginhost.Grant {
	caps := []pluginhost.Capability{pluginhost.CapFSWrite}
	if c.testAction != "" || c.reloadAction != "" {
		caps = append(caps, connector.CapExec)
	}
	g := pluginhost.NewGrant(caps...)
	seen := map[string]bool{}
	for _, p := range c.all() {
		if dir := connector.TargetDir(p); !seen[dir] {
			seen[dir] = true
			g = g.WithPathPrefix(pluginhost.CapFSWrite, dir)
		}
	}
	return g
}

// Deploy writes the files, then runs the test and the reload actions. The host
// keeps the previous files until both have succeeded.
func (c *Connector) Deploy(_ context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.paths.Bundle != "" && len(dep.KeyPEM) == 0 {
		return errors.New("files: bundle_path holds the key, and this delivery carries none")
	}
	write := func(label, path string, data []byte) error {
		if path == "" {
			return nil
		}
		if err := sb.WriteFile(path, data); err != nil {
			return fmt.Errorf("files: write %s: %w", label, err)
		}
		return nil
	}
	if err := write("certificate", c.paths.Cert, dep.CertPEM); err != nil {
		return err
	}
	if err := write("chain", c.paths.Chain, intermediates(dep.CertPEM)); err != nil {
		return err
	}
	if len(dep.KeyPEM) > 0 {
		if err := write("key", c.paths.Key, dep.KeyPEM); err != nil {
			return err
		}
	}
	if c.paths.Bundle != "" {
		bundle := bundled(dep.KeyPEM, dep.CertPEM)
		defer secret.Wipe(bundle)
		if err := write("bundle", c.paths.Bundle, bundle); err != nil {
			return err
		}
	}
	if c.testAction != "" {
		if err := sb.Exec(c.testAction); err != nil {
			return fmt.Errorf("files: configuration test failed, not reloading: %w", err)
		}
	}
	if c.reloadAction != "" {
		if err := sb.Exec(c.reloadAction); err != nil {
			return fmt.Errorf("files: reload: %w", err)
		}
	}
	return nil
}

var pemBegin = []byte("-----BEGIN ")

// intermediates is the served chain without its first certificate, the leaf.
// It is empty for a certificate that was issued without intermediates.
func intermediates(servingPEM []byte) []byte {
	first := bytes.Index(servingPEM, pemBegin)
	if first < 0 {
		return nil
	}
	rest := servingPEM[first+len(pemBegin):]
	next := bytes.Index(rest, pemBegin)
	if next < 0 {
		return nil
	}
	return rest[next:]
}

// bundled is the key followed by the served chain, in one new buffer.
func bundled(keyPEM, servingPEM []byte) []byte {
	out := make([]byte, 0, len(keyPEM)+len(servingPEM)+1)
	out = append(out, keyPEM...)
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return append(out, servingPEM...)
}
