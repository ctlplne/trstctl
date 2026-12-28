// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"trstctl.com/trstctl/internal/crypto/mtls"
)

const (
	decidePath = "/v1/decide"
	statusPath = "/v1/status"
	// concurrentDecisions bounds the requests in work; a request over the bound
	// is told to try again.
	concurrentDecisions = 128
	requestLimit        = 2 * MessageLimit
)

// Handler serves the authority's two questions.
func (a *Authority) Handler() http.Handler {
	slots := make(chan struct{}, concurrentDecisions)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+statusPath, func(w http.ResponseWriter, _ *http.Request) {
		writeAnswer(w, a.Status())
	})
	mux.HandleFunc("POST "+decidePath, func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy; try again", http.StatusServiceUnavailable)
			return
		}
		var request Request
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, requestLimit))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			http.Error(w, "the request does not read", http.StatusBadRequest)
			return
		}
		answer, err := a.Decide(request)
		if err != nil {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		writeAnswer(w, answer)
	})
	return mux
}

func writeAnswer(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(value)
}

// probeFilter drops the line a TCP health probe causes: it connects, sends
// nothing and hangs up, every few seconds.
type probeFilter struct{ out io.Writer }

func (f probeFilter) Write(line []byte) (int, error) {
	if bytes.Contains(line, []byte("TLS handshake error")) && bytes.HasSuffix(line, []byte(": EOF\n")) {
		return len(line), nil
	}
	return f.out.Write(line)
}

// Serve answers on ln with mutually pinned TLS until ctx ends.
func (a *Authority) Serve(ctx context.Context, ln net.Listener, tls mtls.SignerPeerConfig) error {
	pinned, err := mtls.PinnedListener(ln, tls)
	if err != nil {
		return errors.Join(err, ln.Close())
	}
	server := &http.Server{
		Handler:           a.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       5 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          log.New(probeFilter{os.Stderr}, "", log.LstdFlags),
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(pinned) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}
