// SPDX-License-Identifier: BUSL-1.1

package workloadapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/grpcdrain"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadpb"
	"trstctl.com/trstctl/internal/protocols/spiffe/workloadstream"
)

// The Workload API, served on the host that runs the workloads (epic B3).
//
// The shape is SPIRE's, because the clients are SPIRE's: a stock go-spiffe
// client, a spiffe-helper sidecar and an Envoy SDS integration all dial a local
// UDS and speak this contract, and the only way to be usable by them is to be
// the thing they already dial.
//
// What changes versus the control plane's implementation is where the key is
// born. This process generates the SVID key, sends only its public half up the
// agent channel, and hands the private half to the workload over a socket that
// never leaves the machine. The control plane signs an SVID for a key it has
// never seen — the same inversion B2 made for endpoint certificates, applied to
// workload identity.

// Upstream is the control-plane call this server makes on a workload's behalf.
//
// An interface rather than the transport client directly, so the server can be
// exercised without a gRPC control plane — and so the one place that talks
// upward is explicit and small.
type Upstream interface {
	FetchWorkloadSVID(ctx context.Context, publicKeyDER []byte, selectors, audience []string) (*SVIDSet, error)
}

// JWTBundleUpstream is the optional second call of an Upstream: the trust domain's JWT signing
// keys as a JWKS document. An Upstream without it answers a JWT bundle stream as not served.
type JWTBundleUpstream interface {
	FetchJWTBundle(ctx context.Context) (trustDomain string, jwks []byte, err error)
}

// SVIDSet is what the control plane issued.
type SVIDSet struct {
	X509 []X509SVID
	JWT  []JWTSVID
	// Bundle is the trust domain's X.509 authorities, DER-encoded.
	Bundle [][]byte
}

// X509SVID is one issued identity. It carries no private key: the workload's key
// was generated here and is added on the way out, never received.
type X509SVID struct {
	SPIFFEID     string
	CertChainDER [][]byte
	ExpiresAt    time.Time
	Hint         string
}

// JWTSVID is one issued JWT identity.
type JWTSVID struct {
	SPIFFEID  string
	Token     string
	ExpiresAt time.Time
}

// The mandatory SPIFFE Workload API metadata, defined HERE rather than imported
// from internal/protocols/spiffe.
//
// Two string constants are not worth a dependency edge. Importing the control
// plane's SPIFFE package for them pulled its audit and graph sinks — and through
// them the PostgreSQL driver — into the agent binary, which must stay a small
// standalone process with no database client in it. The agent-binary import
// boundary test caught it, correctly.
//
// The values are fixed by the SPIFFE specification, so the two definitions
// cannot drift in any way that matters: if they ever disagree, one of them is
// simply not speaking the Workload API.
const (
	SecurityHeaderKey   = "workload.spiffe.io"
	SecurityHeaderValue = "true"
)

// shutdownGrace is how long open workload streams get to finish on shutdown.
//
// Short on purpose. Workloads reconnect — that is what a Workload API client
// does — so the cost of cutting a stream is one reconnect, and the cost of
// waiting is a restart that appears to hang.
const shutdownGrace = grpcdrain.Grace

// Server is the host-local SPIFFE Workload API.
type Server struct {
	workloadpb.UnimplementedSpiffeWorkloadAPIServer
	up Upstream
	// onIssue reports an issuance for the agent's heartbeat, so the console can
	// show per-host Workload API health. Nil disables reporting.
	onIssue func(spiffeID string, selectors []string)
	limiter *issueLimiter
	cache   *svidCache
	streams *streamLimiter
	// jwtRefresh is how often an open JWT bundle stream asks the control plane for the keys.
	jwtRefresh time.Duration

	// The entries the control plane says this host may serve. allowed is nil
	// until it has said; changed closes when an identity was taken back.
	entriesMu sync.Mutex
	allowed   map[string]string
	applied   string
	changed   chan struct{}
}

// New builds the host-local Workload API server.
func New(up Upstream, onIssue func(string, []string)) *Server {
	return &Server{
		up: up, onIssue: onIssue, limiter: newIssueLimiter(issueBurst, issueRefillEvery),
		cache: newSVIDCache(), streams: newStreamLimiter(maxOpenStreams, maxStreamsPerUID),
		jwtRefresh: defaultJWTBundleRefresh, changed: make(chan struct{}),
	}
}

// AppliedEntries is the digest of the set of entries this server has taken.
func (s *Server) AppliedEntries() string {
	s.entriesMu.Lock()
	defer s.entriesMu.Unlock()
	return s.applied
}

// ApplyEntries takes the set of identities this host may serve, keyed by SPIFFE
// ID with the digest of each entry's terms. It forgets the keys of identities
// that are gone or changed and ends or renews the streams that carried them.
func (s *Server) ApplyEntries(digest string, allowed map[string]string) {
	s.entriesMu.Lock()
	s.allowed, s.applied = maps.Clone(allowed), digest
	if s.allowed == nil {
		s.allowed = map[string]string{}
	}
	current := s.allowed
	s.entriesMu.Unlock()
	if s.cache.withdraw(current) {
		s.entriesMu.Lock()
		close(s.changed)
		s.changed = make(chan struct{})
		s.entriesMu.Unlock()
	}
}

func (s *Server) entryTerms() map[string]string {
	s.entriesMu.Lock()
	defer s.entriesMu.Unlock()
	return maps.Clone(s.allowed)
}

func (s *Server) identitiesChanged() <-chan struct{} {
	s.entriesMu.Lock()
	defer s.entriesMu.Unlock()
	return s.changed
}

// WithJWTBundleRefresh sets how often an open JWT bundle stream asks the control plane for the
// keys, so that a rotated key reaches a workload within that time, and returns s.
func (s *Server) WithJWTBundleRefresh(every time.Duration) *Server {
	s.jwtRefresh = every
	return s
}

// Serve runs the Workload API on a UDS until ctx is canceled.
//
// The socket's directory is owner-only, and the socket itself is chmod 0600
// right after it is created: this endpoint is an identity oracle for every workload on
// the host, so who can reach it IS the access control.
func (s *Server) Serve(ctx context.Context, socketPath string) error {
	if !peerAttestationSupported() {
		return ErrAttestationUnsupported
	}
	if err := PrepareSocket(socketPath); err != nil {
		return err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("workloadapi: listen on %s: %w", socketPath, err)
	}
	// The socket directory is the access control; also keep the socket itself
	// owner-only whatever the process umask is (C0275).
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		return fmt.Errorf("workloadapi: restrict %s: %w", socketPath, err)
	}
	// Credentials that attest at the handshake: a connection whose peer cannot
	// be identified never reaches a handler.
	grpcServer := grpc.NewServer(s.serverOptions()...)
	workloadpb.RegisterSpiffeWorkloadAPIServer(grpcServer, s)

	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		// A Workload API connection is long-lived by design, so a graceful stop
		// alone would wait for as long as one idle workload holds its stream.
		grpcdrain.Stop(grpcServer, shutdownGrace)
	}()
	err = grpcServer.Serve(ln)
	<-done
	s.cache.close()
	if err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return err
	}
	return nil
}

// Bounds on a local workload's use of the host agent (C0276). Every call from
// every local process shares the agent's one control-plane channel and its
// locked-memory budget, so no workload may hold many streams, many calls in
// flight, or a call open without a deadline.
const (
	maxConcurrentStreams = 32
	maxInflightCalls     = 16
	maxRequestBytes      = 64 << 10
	perCallTimeout       = 20 * time.Second
	// maxAudiences and maxAudienceBytes bound a JWT-SVID request.
	maxAudiences     = 16
	maxAudienceBytes = 256
)

func (s *Server) serverOptions() []grpc.ServerOption {
	b := newBulkhead(maxInflightCalls, perCallTimeout)
	return []grpc.ServerOption{
		grpc.Creds(udsPeerCredentials{}),
		grpc.MaxConcurrentStreams(maxConcurrentStreams),
		grpc.MaxRecvMsgSize(maxRequestBytes),
		grpc.UnaryInterceptor(b.unary),
		grpc.StreamInterceptor(s.streamInterceptor),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 10 * time.Second}),
		grpc.KeepaliveParams(keepalive.ServerParameters{MaxConnectionIdle: 10 * time.Minute}),
	}
}

// Per-peer issuance rate (C0276): a workload may ask for a burst of SVIDs,
// then one more per refill interval. SDKs ask once per connection and again
// at rotation, so this leaves normal use untouched.
const (
	issueBurst       = 30
	issueRefillEvery = time.Second
	maxLimiterPeers  = 1024
)

// issueLimiter is a token bucket per attested peer (uid plus selectors).
type issueLimiter struct {
	mu      sync.Mutex
	burst   float64
	refill  time.Duration
	now     func() time.Time
	buckets map[string]*bucketState
}

type bucketState struct {
	tokens float64
	last   time.Time
}

func newIssueLimiter(burst int, refill time.Duration) *issueLimiter {
	return &issueLimiter{burst: float64(burst), refill: refill, now: time.Now, buckets: map[string]*bucketState{}}
}

func (l *issueLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= maxLimiterPeers {
			// Drop buckets that have refilled completely; they carry no state.
			for k, v := range l.buckets {
				if now.Sub(v.last) >= time.Duration(l.burst)*l.refill {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= maxLimiterPeers {
				return false
			}
		}
		b = &bucketState{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += float64(now.Sub(b.last)) / float64(l.refill)
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// peerKey names the attested workload: its user and what the kernel says about it.
func peerKey(ctx context.Context, selectors []string) string {
	key := strings.Join(selectors, "\x00")
	if p, ok := peer.FromContext(ctx); ok {
		if info, ok := p.AuthInfo.(peerAuthInfo); ok {
			key = fmt.Sprintf("%d|%s", info.identity.UID, key)
		}
	}
	return key
}

func (s *Server) admitIssue(ctx context.Context, selectors []string) error {
	key := peerKey(ctx, selectors)
	if s.limiter != nil && !s.limiter.allow(key) {
		return status.Error(codes.ResourceExhausted, "workloadapi: too many SVID requests from this workload; retry later")
	}
	return nil
}

// bulkhead admits at most cap calls at once, refusing the rest at once, and
// gives each admitted call a deadline.
type bulkhead struct {
	slots   chan struct{}
	timeout time.Duration
}

func newBulkhead(inflight int, timeout time.Duration) *bulkhead {
	return &bulkhead{slots: make(chan struct{}, inflight), timeout: timeout}
}

func (b *bulkhead) admit() (release func(), err error) {
	select {
	case b.slots <- struct{}{}:
		return func() { <-b.slots }, nil
	default:
		return nil, status.Error(codes.ResourceExhausted, "workloadapi: the host agent is at capacity; retry")
	}
}

func (b *bulkhead) unary(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	release, err := b.admit()
	if err != nil {
		return nil, err
	}
	defer release()
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	return handler(ctx, req)
}

// Streams are open for as long as a workload runs, so they take no in-flight
// slot and carry no deadline. They are counted instead: in all, and per user.
const (
	maxOpenStreams   = 64
	maxStreamsPerUID = 16
)

type streamLimiter struct {
	mu     sync.Mutex
	total  int
	perUID map[int]int
	maxAll int
	maxUID int
}

func newStreamLimiter(maxAll, maxUID int) *streamLimiter {
	return &streamLimiter{perUID: map[int]int{}, maxAll: maxAll, maxUID: maxUID}
}

func (l *streamLimiter) admit(uid int) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.maxAll || l.perUID[uid] >= l.maxUID {
		return nil, status.Error(codes.ResourceExhausted, "workloadapi: too many open streams; close the ones you no longer use")
	}
	l.total++
	l.perUID[uid]++
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.total--
		if l.perUID[uid]--; l.perUID[uid] <= 0 {
			delete(l.perUID, uid)
		}
	}, nil
}

func (s *Server) streamInterceptor(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
	uid := -1
	if p, ok := peer.FromContext(ss.Context()); ok {
		if info, ok := p.AuthInfo.(peerAuthInfo); ok {
			uid = info.identity.UID
		}
	}
	release, err := s.streams.admit(uid)
	if err != nil {
		return err
	}
	defer release()
	return handler(srv, ss)
}

// requireSecurityHeader enforces the mandatory workload.spiffe.io:true metadata.
//
// Part of the SPIFFE contract, and a real check rather than a formality: it is
// what stops an ambient gRPC client that wandered onto the socket from being
// treated as a workload asking for an identity.
func requireSecurityHeader(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.InvalidArgument, "workloadapi: missing gRPC metadata (security header required)")
	}
	for _, v := range md.Get(SecurityHeaderKey) {
		if v == SecurityHeaderValue {
			return nil
		}
	}
	return status.Errorf(codes.InvalidArgument,
		"workloadapi: security header %s:%s required", SecurityHeaderKey, SecurityHeaderValue)
}

// attest resolves the caller's selectors from the kernel's view of the peer.
func attest(ctx context.Context) ([]string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.Addr == nil {
		return nil, status.Error(codes.Internal, "workloadapi: no peer on this connection")
	}
	// The attestation already happened, at the handshake, where the raw socket
	// was available. Reading it back here rather than re-deriving it means the
	// selectors a handler acts on are exactly the ones the connection was
	// admitted with.
	info, ok := p.AuthInfo.(peerAuthInfo)
	if !ok {
		return nil, status.Error(codes.Internal,
			"workloadapi: this connection was not attested, so no identity can be issued for it")
	}
	return info.identity.Selectors(), nil
}

// retryWhileValid is how long a stream waits to ask again after a renewal
// failed while the certificate it already sent is still good.
const retryWhileValid = 10 * time.Second

// mint asks the control plane for the workload's SVIDs.
//
// The key is generated HERE, on the machine that runs the workload asking for
// it, in locked memory (AN-8); only its public half crosses the network, and
// only its PKCS#8 encoding crosses the local socket to the process that will
// use it.
func (s *Server) mint(selectors []string) func(context.Context) (*issued, error) {
	return func(ctx context.Context) (*issued, error) {
		if err := s.admitIssue(ctx, selectors); err != nil {
			return nil, err
		}
		key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "workloadapi: generate workload key: %v", err)
		}
		callCtx, cancel := context.WithTimeout(ctx, perCallTimeout)
		defer cancel()
		terms := s.entryTerms()
		set, err := s.up.FetchWorkloadSVID(callCtx, key.Public().DER, selectors, nil)
		if err != nil {
			key.Destroy()
			return nil, err
		}
		if set == nil || len(set.X509) == 0 {
			key.Destroy()
			return nil, status.Error(codes.PermissionDenied, "workloadapi: no identity issued for this workload")
		}
		is, err := newIssued(key, set)
		if err != nil {
			return nil, err
		}
		is.terms = terms
		if s.onIssue != nil {
			for _, svid := range set.X509 {
				s.onIssue(svid.SPIFFEID, selectors)
			}
		}
		return is, nil
	}
}

// watchIssued keeps a stream open for the workload's SVIDs. It calls send each
// time the workload has a new set, which is at the first call, at half of the
// certificate's life, and when another stream of the same workload has renewed.
// A workload that reconnects is given the certificate that is still good.
func (s *Server) watchIssued(ctx context.Context, send func(*issued) error) error {
	if err := requireSecurityHeader(ctx); err != nil {
		return err
	}
	selectors, err := attest(ctx)
	if err != nil {
		return err
	}
	key := peerKey(ctx, selectors)
	var sent *issued
	return workloadstream.LoopWake(ctx, s.identitiesChanged, func(ctx context.Context) (time.Duration, error) {
		cur, err := s.cache.current(ctx, key, s.mint(selectors))
		if err != nil {
			if sent != nil && !sent.retired() && time.Now().Before(sent.notAfter) {
				return retryWhileValid, nil
			}
			return 0, err
		}
		if cur != sent {
			if err := send(cur); err != nil {
				return 0, err
			}
			sent = cur
		}
		return workloadstream.Wait(time.Now(), cur.renewAt), nil
	})
}

// FetchX509SVID streams X.509-SVIDs to the calling workload.
func (s *Server) FetchX509SVID(_ *workloadpb.X509SVIDRequest, stream workloadpb.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	return s.watchIssued(stream.Context(), func(is *issued) error {
		resp, err := is.response()
		if err != nil {
			return err
		}
		defer destroyX509SVIDResponse(resp)
		return stream.Send(resp)
	})
}

// FetchX509Bundles streams the trust domain's X.509 bundle to a workload that
// has an identity here. It sends again when the bundle in a renewed set differs.
func (s *Server) FetchX509Bundles(_ *workloadpb.X509BundlesRequest, stream workloadpb.SpiffeWorkloadAPI_FetchX509BundlesServer) error {
	var last []byte
	return s.watchIssued(stream.Context(), func(is *issued) error {
		if len(is.set.X509) == 0 {
			return nil
		}
		id, err := crypto.ParseSPIFFEID(is.set.X509[0].SPIFFEID)
		if err != nil {
			return status.Errorf(codes.Internal, "workloadapi: issued SPIFFE ID: %v", err)
		}
		raw := concatDER(is.set.Bundle)
		if last != nil && bytes.Equal(raw, last) {
			return nil
		}
		last = raw
		return stream.Send(&workloadpb.X509BundlesResponse{Bundles: map[string][]byte{id.Host: raw}})
	})
}

// FetchJWTSVID issues JWT-SVIDs for the calling workload.
func (s *Server) FetchJWTSVID(ctx context.Context, req *workloadpb.JWTSVIDRequest) (*workloadpb.JWTSVIDResponse, error) {
	if err := requireSecurityHeader(ctx); err != nil {
		return nil, err
	}
	if len(req.GetAudience()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "workloadapi: audience is required for a JWT-SVID")
	}
	if len(req.GetAudience()) > maxAudiences {
		return nil, status.Errorf(codes.InvalidArgument, "workloadapi: at most %d audiences", maxAudiences)
	}
	for _, aud := range req.GetAudience() {
		if len(aud) > maxAudienceBytes {
			return nil, status.Errorf(codes.InvalidArgument, "workloadapi: an audience is at most %d bytes", maxAudienceBytes)
		}
	}
	selectors, err := attest(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.admitIssue(ctx, selectors); err != nil {
		return nil, err
	}
	// No key: a JWT-SVID is signed by the trust domain's JWT authority, so
	// nothing is generated here and nothing needs wiping.
	set, err := s.up.FetchWorkloadSVID(ctx, nil, selectors, req.GetAudience())
	if err != nil {
		return nil, err
	}
	if set == nil || len(set.JWT) == 0 {
		return nil, status.Error(codes.PermissionDenied, "workloadapi: no identity issued for this workload")
	}
	out := &workloadpb.JWTSVIDResponse{}
	for _, svid := range set.JWT {
		out.Svids = append(out.Svids, &workloadpb.JWTSVID{SpiffeId: svid.SPIFFEID, Svid: svid.Token})
		if s.onIssue != nil {
			s.onIssue(svid.SPIFFEID, selectors)
		}
	}
	return out, nil
}

// defaultJWTBundleRefresh is how often an open JWT bundle stream asks the control plane for the
// keys, so that a rotated key reaches a workload within that time.
const defaultJWTBundleRefresh = 30 * time.Second

// FetchJWTBundles streams the trust domain's JWT signing keys, as go-spiffe's JWT source and
// spiffe-helper read them. The keys are public, so the caller needs no identity here, only the
// security header. The stream sends again when the keys change.
func (s *Server) FetchJWTBundles(_ *workloadpb.JWTBundlesRequest, stream workloadpb.SpiffeWorkloadAPI_FetchJWTBundlesServer) error {
	ctx := stream.Context()
	if err := requireSecurityHeader(ctx); err != nil {
		return err
	}
	up, ok := s.up.(JWTBundleUpstream)
	if !ok {
		return status.Error(codes.Unimplemented, "workloadapi: this agent has no JWT bundle source")
	}
	var last []byte
	return workloadstream.Loop(ctx, func(ctx context.Context) (time.Duration, error) {
		callCtx, cancel := context.WithTimeout(ctx, perCallTimeout)
		defer cancel()
		trustDomain, jwks, err := up.FetchJWTBundle(callCtx)
		if err != nil {
			return 0, err
		}
		if !bytes.Equal(jwks, last) {
			if err := stream.Send(&workloadpb.JWTBundlesResponse{Bundles: map[string][]byte{trustDomain: jwks}}); err != nil {
				return 0, err
			}
			last = jwks
		}
		return s.jwtRefresh, nil
	})
}

// concatDER joins DER blobs, the encoding the Workload API uses for chains and
// bundles.
func concatDER(ders [][]byte) []byte {
	var out []byte
	for _, der := range ders {
		out = append(out, der...)
	}
	return out
}

// destroyX509SVIDResponse wipes the private keys in a response after it is sent.
//
// The response holds one copy of the PKCS#8 key per SVID, and they are the only
// copies of the workload's private key that exist outside its own process. They
// live for the length of one Send.
func destroyX509SVIDResponse(resp *workloadpb.X509SVIDResponse) {
	if resp == nil {
		return
	}
	for _, svid := range resp.Svids {
		secret.Wipe(svid.X509SvidKey)
	}
}
