// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Revocation lists, OCSP answers and CA certificates are signed objects, and the
// clients that need them commonly fetch them over plain HTTP: checking the
// certificate of an HTTPS address would need the very answer being fetched
// (RFC 5280 section 8, RFC 6960 appendix A). ca.publication_http_addr opens a
// second listener for them. It serves those routes with the limits they have on
// the main listener, and nothing else: no console, API, sign-in or health route.

// publicationHTTPHandler answers only the routes configureRootMux publishes under
// /crl/, /ocsp/ and /aia/.
func (s *Server) publicationHTTPHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.publication != nil {
			if handler, pattern := s.publication.Handler(r); pattern != "" {
				handler.ServeHTTP(w, r)
				return
			}
		}
		http.Error(w, "this address publishes certificate revocation lists, OCSP answers and CA certificates only", http.StatusNotFound)
	})
}

// PublicationHTTPAddr is the plain-HTTP publication address, or "" when it is
// not served.
func (s *Server) PublicationHTTPAddr() string {
	if s.publication == nil {
		return ""
	}
	return s.publicationHTTPAddr
}

// listenPublicationHTTP binds the configured address, so a start that could not
// publish revocation status fails instead of running without it. The listener is
// nil when none is configured.
func (s *Server) listenPublicationHTTP() (net.Listener, error) {
	if s.publicationHTTPAddr == "" {
		return nil, nil
	}
	if s.publication == nil {
		return nil, errors.New("ca.publication_http_addr is set, but this server publishes no certificate revocation status")
	}
	ln, err := net.Listen("tcp", s.publicationHTTPAddr)
	if err != nil {
		return nil, fmt.Errorf("open ca.publication_http_addr: %w", err)
	}
	return ln, nil
}

func (s *Server) runPublicationHTTP(ctx context.Context, ln net.Listener) {
	if ln == nil {
		return
	}
	httpSrv := mainHTTPServer(s.publicationHTTPHandler())
	go func() { // #nosec G118 -- shutdown grace period must outlive the already-canceled parent context (CWE-664)
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()
	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		s.logger.Error("plain-HTTP publication listener stopped", slog.String("addr", ln.Addr().String()), slog.String("error", err.Error()))
	}
}
