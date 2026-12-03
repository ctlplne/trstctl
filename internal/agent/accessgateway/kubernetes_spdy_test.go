// SPDX-License-Identifier: BUSL-1.1

package accessgateway

import (
	"bufio"
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// C0241: a recorded Kubernetes session captures exec and attach content only
// over WebSocket. A client that negotiates SPDY would run a shell the
// recording cannot read, so the gateway refuses it before it reaches the API
// server.
func TestC0241RecordedKubernetesSessionRefusesSPDYExec(t *testing.T) {
	var forwarded atomic.Int32
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		_, _ = io.WriteString(w, "{}")
	}))
	defer api.Close()
	capPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: api.Certificate().Raw})
	capability := localTunnelCapability("k8s-spdy-ticket")
	rec, _ := chConnRecorder(t)
	client, server := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- serveKubernetes(context.Background(), server, []byte("session-token"),
			httpUpstream{URL: api.URL, CAPEM: string(capPEM), ServerName: "example.com", TunnelCapability: capability}, nil, rec)
	}()
	defer func() { _ = client.Close(); <-done }()
	reader := bufio.NewReader(client)
	send := func(path, upgrade string) int {
		t.Helper()
		_ = client.SetDeadline(time.Now().Add(10 * time.Second))
		req, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:18080"+tunnelKubernetesPrefix+capability+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		if upgrade != "" {
			req.Header.Set("Upgrade", upgrade)
			req.Header.Set("Connection", "Upgrade")
		}
		if err := req.Write(client); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(reader, req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	exec := "/api/v1/namespaces/default/pods/web/exec?command=sh&stdin=true"
	if status := send(exec, "SPDY/3.1"); status != http.StatusForbidden || forwarded.Load() != 0 {
		t.Fatalf("a SPDY exec: status %d, forwarded %d; want 403 and none", status, forwarded.Load())
	}
	if status := send("/api/v1/namespaces/default/pods/web/attach?stdin=true", "SPDY/3.1"); status != http.StatusForbidden || forwarded.Load() != 0 {
		t.Fatalf("a SPDY attach: status %d, forwarded %d", status, forwarded.Load())
	}
	if status := send("/api/v1/namespaces/default/pods/web", ""); status != http.StatusOK || forwarded.Load() != 1 {
		t.Fatalf("an ordinary request: status %d, forwarded %d", status, forwarded.Load())
	}
	if status := send(exec, "websocket"); forwarded.Load() != 2 {
		t.Fatalf("a WebSocket exec must reach the API server: status %d, forwarded %d", status, forwarded.Load())
	}
}
