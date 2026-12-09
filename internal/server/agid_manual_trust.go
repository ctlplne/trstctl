// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
)

type signerTrustStatus struct {
	Fingerprint string
	PublicKey   string
	Command     string
}

var signerTrustPage = template.Must(template.New("signer trust").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Signer trust | trstctl</title></head><body><main>
<h1>Signer trust is waiting for an operator</h1>
<p>The control plane is waiting for the signer operator to approve its public verdict key. Signing and administrator setup will become available after approval.</p>
<p>In a trusted control-plane terminal, run <code>trstctl --export-agid-verdict-key</code>. Compare its SHA-256 fingerprint with this one.</p>
<pre>{{.Fingerprint}}</pre>
<p>After the fingerprints match, save this public key as <code>reviewed-verdict-key.pem</code>.</p>
<pre>{{.PublicKey}}</pre>
<p>From your administration terminal, run the command below to give the reviewed key to the signer.</p>
<pre>{{.Command}}</pre>
<p>The control plane checks the signer every five seconds. Reload this page after approval.</p>
</main></body></html>`))

func (s signerTrustStatus) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
	case "/setup/status", "/readyz":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintln(w, `{"state":"signer_trust_pending"}`)
	case "/", "/login", "/setup", "/wizard":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = signerTrustPage.Execute(w, s)
	default:
		http.NotFound(w, r)
	}
}

// Check the signer's existing public pin. This RPC only compares the key that
// the signer reads from its own store. The operator's one-shot installs it.
func awaitExternalSignerTrust(ctx context.Context, cfg *config.Config, deps Deps, logger *slog.Logger) error {
	if cfg.Signer.Mode != config.SignerExternal || cfg.Server.TLS.Mode == config.TLSDisabled || deps.PrepareSignerTrust == nil || deps.Signer == nil {
		return errors.New("a TLS listener, external signer and public verdict key are required")
	}
	id, der, err := deps.PrepareSignerTrust()
	if err != nil {
		return err
	}
	client := deps.Signer.Client()
	if client == nil {
		return errors.New("external signer client unavailable")
	}
	check := func(ctx context.Context) error { return client.ProvisionAgentReachabilityKey(ctx, id, der) }
	if err := check(ctx); !signing.IsAgentTrustUnprovisioned(err) {
		return err
	}
	state := signerTrustStatus{Fingerprint: crypto.SHA256Hex(der), PublicKey: string(crypto.MarshalPublicKeyPEM(der)), Command: cfg.Signer.TrustOperatorCommand}
	ln, err := net.Listen("tcp", cfg.Server.Addr)
	if err != nil {
		return err
	}
	logger.Info("signer trust is waiting for an operator", slog.String("fingerprint", state.Fingerprint), slog.String("addr", ln.Addr().String()))
	return serveUntilSignerTrusted(ctx, ln, cfg.Server.TLS, state, 5*time.Second, check)
}

func serveUntilSignerTrusted(ctx context.Context, ln net.Listener, tlsCfg config.TLS, state signerTrustStatus, interval time.Duration, check func(context.Context) error) error {
	srv := mainHTTPServer(state)
	done := make(chan error, 1)
	go func() { defer close(done); done <- serveControlPlane(srv, ln, tlsCfg, os.Stderr) }()
	defer func() {
		// An invalid TLS file can fail before Serve takes ownership.
		_ = ln.Close()
		_ = srv.Close()
		<-done
	}()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-done:
			return err
		case <-tick.C:
			if err := check(ctx); !signing.IsAgentTrustUnprovisioned(err) {
				return err
			}
		}
	}
}
