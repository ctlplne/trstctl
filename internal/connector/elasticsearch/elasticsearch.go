// SPDX-License-Identifier: BUSL-1.1

// Package elasticsearch deploys renewed HTTP TLS files to Elasticsearch. The
// Elasticsearch SSL resource watcher reloads changed certificate files, so this
// connector only needs filesystem capabilities.
package elasticsearch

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

// Connector writes Elasticsearch HTTP TLS certificate and key files.
type Connector struct {
	certPath string
	keyPath  string
}

var _ connector.Connector = (*Connector)(nil)

// New returns an Elasticsearch connector for the configured HTTP cert and key.
func New(certPath, keyPath string) *Connector {
	return &Connector{certPath: certPath, keyPath: keyPath}
}

// Name identifies the connector.
func (c *Connector) Name() string { return "elasticsearch" }

// Capabilities grants read/write on configured TLS directories. No network or
// process execution is needed for watched-file reload.
func (c *Connector) Capabilities() pluginhost.Grant {
	return fileGrant(c.certPath, c.keyPath)
}

// Deploy writes the renewed certificate/key for Elasticsearch's watched files.
func (c *Connector) Deploy(_ context.Context, sb connector.Sandbox, dep connector.Deployment) error {
	return deployFiles("elasticsearch", c.certPath, c.keyPath, sb, dep)
}

func deployFiles(prefix, certPath, keyPath string, sb connector.Sandbox, dep connector.Deployment) error {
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

func fileGrant(certPath, keyPath string) pluginhost.Grant {
	g := pluginhost.NewGrant(pluginhost.CapFSRead, pluginhost.CapFSWrite).
		WithPathPrefix(pluginhost.CapFSRead, connector.TargetDir(certPath)).
		WithPathPrefix(pluginhost.CapFSWrite, connector.TargetDir(certPath))
	if d := connector.TargetDir(keyPath); d != connector.TargetDir(certPath) {
		g = g.WithPathPrefix(pluginhost.CapFSRead, d).WithPathPrefix(pluginhost.CapFSWrite, d)
	}
	return g
}
