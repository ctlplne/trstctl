// SPDX-License-Identifier: BUSL-1.1

package signing

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/keepalive"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/memlimit"
	signerpb "trstctl.com/trstctl/internal/signing/proto"
	"trstctl.com/trstctl/internal/unixsock"
)

// maxMessageBytes bounds each gRPC message. Large public destruction evidence
// uses bounded streaming frames while signing requests remain digest-sized.
const maxMessageBytes = 1 << 20 // 1 MiB

// maxConcurrentStreams caps concurrent HTTP/2 streams at the gRPC transport as a
// first AN-7 bound (gRPC's default is effectively unbounded). The application
// layer adds a tighter semaphore over the expensive RPCs (see bulkhead.go). It
// is set above defaultMaxInflight so cheap RPCs (Health/GetPublicKey/DestroyKey)
// still get through while expensive ones are shedding load.
const maxConcurrentStreams = 256

// gracefulStopBound is how long shutdown waits for in-flight RPCs before it
// stops the server hard, so key zeroization is never held by a stalled stream.
const gracefulStopBound = 30 * time.Second

// ServeOptions tunes the serving path. The zero value uses safe defaults.
type ServeOptions struct {
	// MaxInflight bounds concurrent expensive (key-using) RPCs; excess is
	// rejected with RESOURCE_EXHAUSTED (AN-7, SIGNER-001). <=0 means
	// defaultMaxInflight.
	MaxInflight int
	// MaxCustodyInflight bounds concurrent tenant KEK custody RPCs in a pool
	// separate from MaxInflight; zero uses defaultMaxCustodyInflight.
	MaxCustodyInflight int

	// AllowInsecureDevNonLinux permits the local-development fallback on
	// non-Linux hosts that cannot provide SO_PEERCRED/getpeereid-style UDS peer
	// credentials. The production default is false: if the signer cannot bind a
	// UDS peer to the expected uid, it refuses to serve.
	AllowInsecureDevNonLinux bool
}

// Serve runs an in-memory signing service on a Unix domain socket at socketPath
// (keys do not survive a restart). For persistent CA-key custody, build a
// persistent server and use ServeServer.
func Serve(ctx context.Context, socketPath string) error {
	return ServeServer(ctx, socketPath, NewServer())
}

// ServeServer runs the given signing server on a Unix domain socket at
// socketPath until ctx is canceled, then drains in-flight requests and zeroizes
// all keys. The socket lives in a 0700 directory as a 0600 socket, and
// connections are restricted to the signer's own uid (SO_PEERCRED on Linux). A
// persistent server (NewPersistentServer) gives the issuing CA key custody that
// survives a restart (R3.2).
func ServeServer(ctx context.Context, socketPath string, svc *Server) error {
	return ServeServerWithOptions(ctx, socketPath, svc, ServeOptions{})
}

// ServeServerWithOptions is ServeServer with explicit AN-7 tuning.
func ServeServerWithOptions(ctx context.Context, socketPath string, svc *Server, opts ServeOptions) error {
	ln, err := listenUDS(socketPath, opts)
	if err != nil {
		return err
	}
	return serveGRPC(ctx, ln, svc, opts, nil)
}

// ServeServerMTLS runs the signing server on a TCP listener bound to addr, over
// gRPC-on-mTLS, until ctx is canceled, then drains in-flight requests and
// zeroizes all keys. This is the cross-node alternative to the UDS path (AN-4
// multi-node mode, SIGNER-005 / design §3, §5.2): the channel is TLS 1.3,
// AEAD-only, with the signer and the control plane each PINNING the other's
// certificate (see internal/crypto/mtls.SignerServerCredentials) — an untrusted
// or merely CA-signed-but-unpinned peer is rejected at the handshake. The signer
// keeps no HTTP server and no SQL driver (AN-4); mTLS is just a transport
// credential on the same gRPC SignerService. addr is a host:port (use ":9443"
// for all interfaces). The same AN-7 bulkhead bounds apply as on the UDS path.
func ServeServerMTLS(ctx context.Context, addr string, svc *Server, tlsCfg mtls.SignerPeerConfig, opts ServeOptions) error {
	creds, err := mtls.SignerServerCredentials(tlsCfg)
	if err != nil {
		return fmt.Errorf("signer mTLS credentials: %w", err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen tcp %s: %w", addr, err)
	}
	return serveGRPC(ctx, ln, svc, opts, grpc.Creds(creds))
}

// serveGRPC registers svc on a gRPC server over ln and serves until ctx is
// canceled, then drains and zeroizes. When creds is nil the channel is the bare
// (UDS) transport whose security is filesystem permissions + SO_PEERCRED; when
// creds is non-nil (mTLS) the transport is mutually authenticated and pinned. The
// AN-7 bulkhead and message bounds are identical on both paths.
func serveGRPC(ctx context.Context, ln net.Listener, svc *Server, opts ServeOptions, creds grpc.ServerOption) error {
	// The signer certifies keys too (leaf, agent and ceremony paths); warm the
	// weak-key checks' one-time tables off the request path.
	memlimit.Apply()
	go crypto.WarmWeakKeyChecks()
	// AN-7 backpressure: bound concurrent expensive RPCs and reject the excess
	// fast with RESOURCE_EXHAUSTED, so a flood of Sign/GenerateKey calls cannot
	// exhaust the signer (SIGNER-001). MaxConcurrentStreams caps HTTP/2 streams
	// at the transport; the unary interceptor enforces the in-flight semaphore
	// and a per-RPC deadline at the application layer.
	inflight := opts.MaxInflight
	if inflight <= 0 {
		inflight = defaultMaxInflight
	}
	lim := newLimiter(inflight)
	custodyInflight := opts.MaxCustodyInflight
	if custodyInflight <= 0 {
		custodyInflight = defaultMaxCustodyInflight
	}
	serverOpts := []grpc.ServerOption{
		grpc.MaxRecvMsgSize(maxMessageBytes),
		grpc.MaxSendMsgSize(maxMessageBytes),
		grpc.MaxConcurrentStreams(maxConcurrentStreams),
		grpc.UnaryInterceptor(bulkheadInterceptorWithCustody(lim, newCustodyLimiter(custodyInflight))),
		// Reap half-open peers so an ungraceful control-plane disconnect does
		// not leak stream slots (C0561).
		grpc.KeepaliveParams(keepalive.ServerParameters{Time: 30 * time.Second, Timeout: 20 * time.Second}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second, PermitWithoutStream: true}),
	}
	if creds != nil {
		serverOpts = append(serverOpts, creds)
	}
	srv := grpc.NewServer(serverOpts...)
	signerpb.RegisterSignerServiceServer(srv, svc)

	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()

	select {
	case <-ctx.Done():
		stopped := make(chan struct{})
		go func() { srv.GracefulStop(); close(stopped) }() // wait for in-flight RPCs to finish...
		select {
		case <-stopped:
		case <-time.After(gracefulStopBound):
			srv.Stop() // a stalled stream must not delay key zeroization forever (C0561)
			<-stopped
		}
		svc.Shutdown() // ...then zeroize keys (no handler is running now)
		<-errc         // Serve returns nil after GracefulStop
		return nil
	case err := <-errc:
		svc.Shutdown()
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		return nil
	}
}

// listenUDS creates the socket directory (0700), removes any stale socket,
// creates the socket as 0600, verifies that exact mode, and wraps the listener
// with peer-uid authentication.
func listenUDS(socketPath string, opts ServeOptions) (net.Listener, error) {
	if err := unixsock.CheckPath("the signer's --socket", socketPath); err != nil {
		return nil, err
	}
	if !peerCredentialsSupported() && !opts.AllowInsecureDevNonLinux {
		return nil, fmt.Errorf("%w: UDS peer credentials are unavailable; pass the explicit development override only for local non-Linux testing", ErrUnsupportedHardening)
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create socket dir: %w", err)
	}
	if err := enforceExactSocketDirMode(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	ln, err := listenPrivateUnixSocket(socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix: %w", err)
	}
	if err := enforceExactSocketMode(socketPath, 0o600, os.Chmod); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux), nil
}

type socketChmodFunc func(string, os.FileMode) error

// enforceExactSocketMode accepts the atomically-created mode without issuing a
// redundant chmod. Some bind filesystems (notably Docker Desktop fakeowner)
// reject mode-changing chmod on a Unix socket even though they honor umask at
// bind time. A filesystem that did not honor the creation mask gets one strict
// chmod attempt, followed by an exact type/mode recheck; it never gets a
// permissions-only fallback.
// enforceExactSocketDirMode gives the socket's directory the same scrutiny the
// socket itself gets below, which it previously did not have.
//
// The old code called os.MkdirAll and then os.Chmod and trusted both. MkdirAll is
// a no-op when the path already exists, and os.Chmod FOLLOWS SYMLINKS — so a
// pre-existing symlink at the socket directory path meant this chmod'd the
// attacker's target directory to 0700 and then created the signer's socket
// inside it. That is the AN-4 isolated signer, the one process holding CA private
// keys; its socket directory is precisely what must not be attacker-controlled.
// Lstat is what makes the check symlink-safe, exactly as enforceExactSocketMode
// already did for the socket.
func enforceExactSocketDirMode(dir string, want os.FileMode) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("inspect socket dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("inspect socket dir: %s is a symlink; refusing to place the signer socket "+
			"behind a link whose target this process does not control", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("inspect socket dir: %s is not a directory", dir)
	}
	if info.Mode().Perm() == want.Perm() {
		return nil
	}
	// C0121: never re-mode a directory the signer does not own or a shared one
	// (a sticky parent such as /tmp); refuse instead.
	if uid, ok := fileOwnerUID(info); ok && int(uid) != os.Geteuid() {
		return fmt.Errorf("socket dir %s is owned by uid %d, not the signer's uid %d; refusing to change its mode", dir, uid, os.Geteuid())
	}
	if info.Mode()&os.ModeSticky != 0 {
		return fmt.Errorf("socket dir %s is shared (sticky, like /tmp); refusing to change its mode, choose a private directory", dir)
	}
	// A directory any local user can write may already hold entries the signer
	// did not put there; tightening it afterwards does not make it private.
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Errorf("socket dir %s is world-writable (%04o); refusing to change its mode, "+
			"choose a private directory or set it to %04o yourself", dir, info.Mode().Perm(), want.Perm())
	}
	// #nosec G302 -- 0700 on a directory: the execute bit is required to traverse it (CWE-276)
	if err := os.Chmod(dir, want.Perm()); err != nil {
		return fmt.Errorf("chmod socket dir: %w", err)
	}
	info, err = os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("reinspect socket dir: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != want.Perm() {
		return fmt.Errorf("socket dir mode = %s, want exact %04o directory", info.Mode(), want.Perm())
	}
	return nil
}

func enforceExactSocketMode(socketPath string, want os.FileMode, chmod socketChmodFunc) error {
	info, err := os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("inspect socket mode: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("inspect socket mode: %s is not a Unix socket", socketPath)
	}
	if info.Mode().Perm() == want.Perm() {
		return nil
	}
	if err := chmod(socketPath, want.Perm()); err != nil {
		return fmt.Errorf("chmod socket: %w", err)
	}
	info, err = os.Lstat(socketPath)
	if err != nil {
		return fmt.Errorf("reinspect socket mode: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm() {
		return fmt.Errorf("socket mode = %s, want exact %04o Unix socket", info.Mode(), want.Perm())
	}
	return nil
}
