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
	root, err := openSocketDir(filepath.Dir(socketPath), true, 0o700)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	name := filepath.Base(socketPath)
	if err := root.Remove(name); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove stale socket: %w", err)
	}
	ln, err := listenPrivateUnixSocket(socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix: %w", err)
	}
	if err := enforceExactSocketMode(root, name, 0o600, root.Chmod); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return newPeerAuthListener(ln, os.Geteuid(), opts.AllowInsecureDevNonLinux), nil
}

type socketChmodFunc func(string, os.FileMode) error

// openSocketDir pins the actual socket directory. The temporary ancestor root
// only bootstraps missing parents; socket inspection and mutation use the final
// directory descriptor. OpenRoot alone follows a final symlink, so compare its
// opened directory with the preceding no-follow inspection before trusting it.
func openSocketDir(dir string, create bool, want os.FileMode) (*os.Root, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve socket dir: %w", err)
	}
	dir = absDir
	ancestor := filepath.Dir(dir)
	name := filepath.Base(dir)
	if ancestor == dir && filepath.IsAbs(dir) {
		return nil, fmt.Errorf("socket dir must be a private directory, not the filesystem root")
	}
	var parent *os.Root
	for {
		var err error
		parent, err = os.OpenRoot(ancestor)
		if err == nil {
			break
		}
		if !create || !os.IsNotExist(err) || filepath.Dir(ancestor) == ancestor {
			return nil, fmt.Errorf("open socket dir parent: %w", err)
		}
		name = filepath.Join(filepath.Base(ancestor), name)
		ancestor = filepath.Dir(ancestor)
	}
	defer func() { _ = parent.Close() }()
	info, err := parent.Lstat(name)
	if os.IsNotExist(err) && create {
		if err := parent.MkdirAll(name, 0o700); err != nil {
			return nil, fmt.Errorf("create socket dir: %w", err)
		}
		info, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, fmt.Errorf("inspect socket dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("inspect socket dir: %s is a symlink; refusing to place the signer socket "+
			"behind a link whose target this process does not control", dir)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("inspect socket dir: %s is not a directory", dir)
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, fmt.Errorf("open socket dir: %w", err)
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, fmt.Errorf("socket dir changed while opening its directory handle")
	}
	if err := enforceSocketDirMode(root, dir, want); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// enforceExactSocketDirMode keeps the path-based check used by callers that only
// inspect an existing directory. The mode correction itself uses its pinned
// descriptor; a replaced path cannot redirect chmod to another directory.
func enforceExactSocketDirMode(dir string, want os.FileMode) error {
	root, err := openSocketDir(dir, false, want)
	if err != nil {
		return err
	}
	return root.Close()
}

func enforceSocketDirMode(root *os.Root, dir string, want os.FileMode) error {
	info, err := root.Stat(".")
	if err != nil {
		return fmt.Errorf("inspect socket dir: %w", err)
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
	if err := root.Chmod(".", want.Perm()); err != nil {
		return fmt.Errorf("chmod socket dir: %w", err)
	}
	info, err = root.Stat(".")
	if err != nil {
		return fmt.Errorf("reinspect socket dir: %w", err)
	}
	if !info.IsDir() || info.Mode().Perm() != want.Perm() {
		return fmt.Errorf("socket dir mode = %s, want exact %04o directory", info.Mode(), want.Perm())
	}
	return nil
}

// enforceExactSocketMode accepts the atomically-created mode without a redundant
// chmod, which fakeowner filesystems can reject. Any correction and exact
// type/mode recheck stay within the already-pinned socket directory.
func enforceExactSocketMode(root *os.Root, name string, want os.FileMode, chmod socketChmodFunc) error {
	info, err := root.Lstat(name)
	if err != nil {
		return fmt.Errorf("inspect socket mode: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("inspect socket mode: %s is not a Unix socket", name)
	}
	if info.Mode().Perm() == want.Perm() {
		return nil
	}
	if err := chmod(name, want.Perm()); err != nil {
		return fmt.Errorf("chmod socket: %w", err)
	}
	info, err = root.Lstat(name)
	if err != nil {
		return fmt.Errorf("reinspect socket mode: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != want.Perm() {
		return fmt.Errorf("socket mode = %s, want exact %04o Unix socket", info.Mode(), want.Perm())
	}
	return nil
}
