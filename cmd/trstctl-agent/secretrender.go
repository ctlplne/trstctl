// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/agent/secretrender"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/netsec"
)

// runSecretRender keeps the configured secret templates rendered (A238): a
// self-contained mode that reads secrets with an API token and needs no
// enrollment.
func runSecretRender(ctx context.Context, path string) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator's --secret-render-config (CWE-22)
	if err != nil {
		return err
	}
	var cfg secretrender.Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	// A control plane on a private address is reached with its CA pinned; without
	// a ca_file the server is a public https endpoint (or loopback http).
	var cp *http.Client
	if cfg.CAFile != "" {
		// The CA pin applies only to TLS: an http URL would send the pod and
		// session tokens in clear text, so the scheme rule holds with a CA too.
		if err := netsec.RequireSecureEndpoint(cfg.Server); err != nil {
			return err
		}
		pem, err := os.ReadFile(cfg.CAFile) // #nosec G304 -- operator-configured CA bundle (CWE-22)
		if err != nil {
			return err
		}
		transport, err := mtls.ControlPlaneHTTPTransport(pem)
		if err != nil {
			return err
		}
		cp = netsec.ClientFor(transport, 15*time.Second, nil)
	} else if cp, err = netsec.OutboundClientForEndpoint(cfg.Server, 15*time.Second); err != nil {
		return err
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if cfg.LoginMethod != "" {
		// A238-L1: sign in as the workload; the session is ended on stop.
		session, err := secretrender.NewSessionClient(cfg.Server, cfg.Tenant, cfg.LoginMethod, cfg.LoginCredentialFile, cp)
		if err != nil {
			return err
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := session.Close(closeCtx); err != nil {
				logger.Warn("the machine session could not be ended", "error", err.Error())
			}
		}()
		renderer, err := secretrender.New(cfg, session, session, logger)
		if err != nil {
			return err
		}
		renderer.UseLeases(session)
		return renderer.Run(ctx)
	}
	client, err := secretrender.NewHTTPClient(cfg.Server, cfg.Tenant, cfg.TokenFile, cp)
	if err != nil {
		return err
	}
	renderer, err := secretrender.New(cfg, client, client, logger)
	if err != nil {
		return err
	}
	renderer.UseLeases(client)
	return renderer.Run(ctx)
}
