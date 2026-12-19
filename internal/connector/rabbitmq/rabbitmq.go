// SPDX-License-Identifier: BUSL-1.1

// Package rabbitmq deploys renewed TLS files to RabbitMQ and asks the broker to
// refresh its PEM cache through a fixed rabbitmqctl invocation.
package rabbitmq

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/pluginhost"
)

// Connector writes RabbitMQ TLS certificate and key files.
type Connector struct {
	certPath string
	keyPath  string
	reload   []string
}

var _ connector.Connector = (*Connector)(nil)

// New returns a RabbitMQ connector for the configured server cert and key.
func New(certPath, keyPath string) *Connector {
	return &Connector{certPath: certPath, keyPath: keyPath, reload: []string{"rabbitmqctl", "eval", "ssl:clear_pem_cache()."}}
}

// Name identifies the connector.
func (c *Connector) Name() string { return "rabbitmq" }

// Capabilities grants read/write on configured TLS directories and process exec
// for the direct rotate command.
func (c *Connector) Capabilities() pluginhost.Grant {
	return fileGrant(c.certPath, c.keyPath, true)
}

// Deploy writes the renewed certificate/key and rotates RabbitMQ certificates.
func (c *Connector) Deploy(_ context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	return deployFiles("rabbitmq", c.certPath, c.keyPath, c.reload, sb, dep)
}

func deployFiles(prefix, certPath, keyPath string, reload []string, sb connector.Sandbox, dep connector.Deployment) error {
	oldCert, hadCert, err := readExisting(sb, certPath)
	if err != nil {
		return fmt.Errorf("%s: read current certificate: %w", prefix, err)
	}
	defer secret.Wipe(oldCert)
	oldKey, hadKey, err := readExisting(sb, keyPath)
	if err != nil {
		return fmt.Errorf("%s: read current key: %w", prefix, err)
	}
	defer secret.Wipe(oldKey)
	if hadCert && bytes.Equal(oldCert, dep.CertPEM) && (len(dep.KeyPEM) == 0 || hadKey && bytes.Equal(oldKey, dep.KeyPEM)) {
		return nil
	}
	if err := sb.WriteFile(certPath, dep.CertPEM); err != nil {
		return fmt.Errorf("%s: write certificate: %w", prefix, err)
	}
	if len(dep.KeyPEM) > 0 {
		if err := sb.WriteFile(keyPath, dep.KeyPEM); err != nil {
			return errors.Join(fmt.Errorf("%s: write key: %w", prefix, err), rollback(sb, certPath, oldCert, hadCert, keyPath, oldKey, hadKey))
		}
	}
	if len(reload) > 0 {
		if err := sb.Exec(reload[0], reload[1:]...); err != nil {
			if rb := rollback(sb, certPath, oldCert, hadCert, keyPath, oldKey, hadKey); rb != nil {
				return fmt.Errorf("%s: reload failed and rollback failed: reload=%w rollback=%w", prefix, err, rb)
			}
			// A failed call may have cleared the cache before losing its reply.
			if retry := sb.Exec(reload[0], reload[1:]...); retry != nil {
				return fmt.Errorf("%s: reload failed: %w, files restored but cache refresh failed: %w", prefix, err, retry)
			}
			return fmt.Errorf("%s: reload failed, previous files restored and cache cleared: %w", prefix, err)
		}
	}
	return nil
}

func readExisting(sb connector.Sandbox, file string) ([]byte, bool, error) {
	b, err := sb.ReadFile(file)
	if err == nil {
		return b, true, nil
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	return nil, false, err
}

func rollback(sb connector.Sandbox, certPath string, oldCert []byte, hadCert bool, keyPath string, oldKey []byte, hadKey bool) error {
	var result error
	if hadCert {
		if err := sb.WriteFile(certPath, oldCert); err != nil {
			result = fmt.Errorf("restore certificate: %w", err)
		}
	} else {
		result = errors.New("no previous certificate to restore, inspect the first installation")
	}
	if hadKey {
		if err := sb.WriteFile(keyPath, oldKey); err != nil {
			result = errors.Join(result, fmt.Errorf("restore key: %w", err))
		}
	}
	return result
}

func fileGrant(certPath, keyPath string, exec bool) pluginhost.Grant {
	caps := []pluginhost.Capability{pluginhost.CapFSRead, pluginhost.CapFSWrite}
	if exec {
		caps = append(caps, connector.CapExec)
	}
	g := pluginhost.NewGrant(caps...).
		WithPathPrefix(pluginhost.CapFSRead, connector.TargetDir(certPath)).
		WithPathPrefix(pluginhost.CapFSWrite, connector.TargetDir(certPath))
	if d := connector.TargetDir(keyPath); d != connector.TargetDir(certPath) {
		g = g.WithPathPrefix(pluginhost.CapFSRead, d).WithPathPrefix(pluginhost.CapFSWrite, d)
	}
	return g
}
