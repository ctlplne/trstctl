// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// enrollTrustCheckEvery is how often a request looks at the CA file. The kubelet gives a mounted
// ConfigMap a new file within about a minute, so a changed bundle is in force within two.
const enrollTrustCheckEvery = 15 * time.Second

// enrollTrustTransport verifies the control plane under the CA file as it is now. A restored
// control plane can present another HTTPS certificate, and whoever replaces the bundle must
// not have to restart the agent. A replacement that does not parse keeps the bundle that
// worked, and says so once.
type enrollTrustTransport struct {
	path       string
	build      func([]byte) (*http.Transport, error)
	checkEvery time.Duration

	mu        sync.Mutex
	current   *http.Transport
	sha256    string
	lastCheck time.Time
	lastErr   string
}

func newEnrollTrustTransport(path string, caPEM []byte) (*enrollTrustTransport, error) {
	t := &enrollTrustTransport{path: path, build: mtls.ControlPlaneHTTPTransport, checkEvery: enrollTrustCheckEvery}
	if err := t.install(caPEM); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *enrollTrustTransport) install(caPEM []byte) error {
	next, err := t.build(caPEM)
	if err != nil {
		return err
	}
	previous := t.current
	t.current, t.sha256, t.lastErr = next, crypto.SHA256Hex(caPEM), ""
	if previous != nil {
		previous.CloseIdleConnections()
	}
	return nil
}

// refresh reads a changed file. It never clears a transport that works.
func (t *enrollTrustTransport) refresh() {
	now := time.Now()
	if !t.lastCheck.IsZero() && now.Sub(t.lastCheck) < t.checkEvery {
		return
	}
	t.lastCheck = now
	caPEM, err := os.ReadFile(t.path) // #nosec G304 -- the operator's own public CA bundle (CWE-22)
	if err != nil {
		t.complain(fmt.Sprintf("the CA bundle %s cannot be read, so the one loaded earlier stays in force: %v", t.path, err))
		return
	}
	if crypto.SHA256Hex(caPEM) == t.sha256 {
		return
	}
	if err := t.install(caPEM); err != nil {
		t.complain(fmt.Sprintf("the CA bundle %s changed but does not hold usable CA certificates, so the one loaded earlier stays in force: %v", t.path, err))
		return
	}
	fmt.Printf("trstctl-agent: the CA bundle %s changed and is now in force (sha256 %s)\n", t.path, t.sha256[:16])
}

func (t *enrollTrustTransport) complain(message string) {
	if t.lastErr != message {
		fmt.Fprintln(os.Stderr, "trstctl-agent:", message)
	}
	t.lastErr = message
}

// RoundTrip implements http.RoundTripper over the bundle in force now.
func (t *enrollTrustTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.mu.Lock()
	t.refresh()
	current := t.current
	t.mu.Unlock()
	return current.RoundTrip(r)
}
