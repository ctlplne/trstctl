// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
)

// largeAnswer is the size in bytes from which an answer is compressed.
const largeAnswer = 64 << 10

// compressLargeAnswers sends the console's files and large lists with gzip to a client that
// accepts it. The lists of an estate with 10,000 endpoints have tens of megabytes. Over a
// slow line they did not arrive before the server's write timeout.
//
// A compressed answer can tell its length to somebody who watches the line and also chooses
// part of its text. So nothing that returns a secret is compressed: only GET answers of the
// API that are lists by their size, without the routes that hold secrets.
func compressLargeAnswers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Range") != "" || !mayCompress(r.URL.Path) || !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		answer := &largeAnswerWriter{ResponseWriter: w}
		defer answer.finish()
		next.ServeHTTP(answer, r)
	})
}

func mayCompress(path string) bool {
	if strings.HasPrefix(path, "/assets/") {
		return true
	}
	api, ok := strings.CutPrefix(path, "/api/v1/")
	return ok && !strings.HasPrefix(api, "secret") && !strings.HasPrefix(api, "transit") && !strings.HasPrefix(api, "access/")
}

func acceptsGzip(header string) bool {
	for _, coding := range strings.Split(header, ",") {
		name, params, _ := strings.Cut(coding, ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		weight, weighted := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(params), " ", ""), "q=")
		q, err := strconv.ParseFloat(weight, 64)
		return !weighted || (err == nil && q > 0)
	}
	return false
}

// largeAnswerWriter holds an answer back until it knows whether it is large: from
// Content-Length, or else from the first bytes.
type largeAnswerWriter struct {
	http.ResponseWriter
	status  int
	started bool
	held    []byte
	zip     *gzip.Writer
}

func (w *largeAnswerWriter) WriteHeader(status int) {
	if w.started || status < http.StatusOK {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	if w.status == 0 {
		w.status = status
	}
	if size, err := strconv.Atoi(w.Header().Get("Content-Length")); err == nil {
		w.start(size)
	}
}

func (w *largeAnswerWriter) Write(p []byte) (int, error) {
	if !w.started {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		if size := len(w.held) + len(p); size < largeAnswer && w.compressible() {
			w.held = append(w.held, p...)
			return len(p), nil
		}
		w.start(len(w.held) + len(p))
		if err := w.release(); err != nil {
			return 0, err
		}
	}
	return w.write(p)
}

func (w *largeAnswerWriter) write(p []byte) (int, error) {
	if w.zip != nil {
		return w.zip.Write(p)
	}
	return w.ResponseWriter.Write(p) // #nosec G705 -- passes on the handler's answer unchanged; only declared JSON, CSV, scripts, styles and images are ever held back (CWE-79)
}

// release writes the bytes that were held back.
func (w *largeAnswerWriter) release() error {
	held := w.held
	w.held = nil
	if len(held) == 0 {
		return nil
	}
	_, err := w.write(held)
	return err
}

func (w *largeAnswerWriter) compressible() bool {
	header := w.Header()
	return w.status == http.StatusOK && header.Get("Content-Encoding") == "" && compressible(header.Get("Content-Type"))
}

func (w *largeAnswerWriter) start(size int) {
	w.started = true
	header := w.Header()
	if size >= largeAnswer && w.compressible() {
		header.Del("Content-Length")
		header.Del("Accept-Ranges")
		header.Set("Content-Encoding", "gzip")
		header.Add("Vary", "Accept-Encoding")
		// The only error is an unknown level.
		w.zip, _ = gzip.NewWriterLevel(w.ResponseWriter, gzip.BestSpeed)
	}
	w.ResponseWriter.WriteHeader(w.status)
}

func compressible(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	switch strings.TrimSpace(mediaType) {
	case "application/json", "text/csv", "text/javascript", "text/css", "image/svg+xml":
		return true
	}
	return false
}

func (w *largeAnswerWriter) finish() {
	if !w.started && w.status != 0 {
		w.start(0)
		_ = w.release()
	}
	if w.zip != nil {
		_ = w.zip.Close()
	}
}
