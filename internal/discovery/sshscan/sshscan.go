// SPDX-License-Identifier: BUSL-1.1

// Package sshscan discovers SSH host keys by non-invasive SSH handshakes over
// operator-defined ranges (F2/F42, S6.3) — the SSH counterpart of
// internal/discovery/netscan. It runs on its own bounded worker pool (AN-7):
// concurrency is capped and the producer is throttled by backpressure, so a scan
// can neither flood the host nor starve another subsystem. Targets are
// host:port; netscan.ExpandRange turns CIDR ranges into them.
//
// Each probe captures the server's host key through the crypto boundary
// (internal/crypto/sshprobe); this package imports no crypto.
package sshscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"syscall"
	"time"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto/sshprobe"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/sshinv"
)

// Prober captures the host key served at addr. The default uses the crypto
// boundary's non-invasive SSH probe; tests inject a fake.
type Prober func(ctx context.Context, addr string) (sshinv.Found, error)

// DefaultProber performs a non-invasive SSH handshake and returns the host key.
func DefaultProber(ctx context.Context, addr string) (sshinv.Found, error) {
	return hostKeyProbe(ctx, addr)
}

func hostKeyProbe(ctx context.Context, addr string, opts ...sshprobe.Option) (sshinv.Found, error) {
	res, err := sshprobe.Probe(ctx, addr, opts...)
	if err != nil {
		return sshinv.Found{}, err
	}
	return hostKeyFound(addr, res), nil
}

func hostKeyFound(addr string, res sshprobe.Result) sshinv.Found {
	return sshinv.Found{
		Source:      sshinv.SourceHostProbe,
		Location:    addr,
		KeyType:     res.HostKeyType,
		Fingerprint: res.FingerprintSHA256,
	}
}

// allHostKeys finds every host key the server at addr offers: one for each key type.
func allHostKeys(ctx context.Context, addr string, opts ...sshprobe.Option) ([]sshinv.Found, error) {
	results, err := sshprobe.ProbeAll(ctx, addr, opts...)
	if err != nil {
		return nil, err
	}
	found := make([]sshinv.Found, 0, len(results))
	for _, res := range results {
		found = append(found, hostKeyFound(addr, res))
	}
	return found, nil
}

// Report summarizes a scan.
type Report struct {
	Targets    int
	Discovered int
	Failed     int
	Rejected   int
	Blocked    int
	// TargetResults holds one bounded outcome per submitted address (sorted by
	// target) so a partial sweep names which host failed or was blocked and why.
	TargetResults []TargetResult
}

// TargetResult is one target's terminal outcome.
type TargetResult struct {
	Kind   string
	Target string
	Status string
	Error  string
}

// Target outcome statuses carried in Report.TargetResults.
const (
	TargetSucceeded = "succeeded"
	TargetFailed    = "failed"
	TargetBlocked   = "blocked"
	TargetRejected  = "rejected"
	// TargetKindSSH labels SSH host-key probes in per-target results.
	TargetKindSSH = "ssh"
)

type config struct {
	prober        Prober
	allKeys       func(ctx context.Context, addr string) ([]sshinv.Found, error)
	injected      bool
	dialControl   func(network, address string, c syscall.RawConn) error
	workers       int
	queue         int
	backoff       time.Duration
	allowRFC1918  bool
	allowLoopback bool
	blockedHook   BlockedTargetHook
}

// Option configures a Scanner.
type Option func(*config)

// BlockedTarget is a target skipped before any network dial.
type BlockedTarget struct {
	Address string
	Reason  string
}

// BlockedTargetHook observes targets blocked by the SSRF/reserved-address guard.
type BlockedTargetHook func(context.Context, BlockedTarget)

// WithProber overrides the probe function (tests).
func WithProber(p Prober) Option {
	return func(c *config) {
		if p != nil {
			c.prober = p
			c.injected = true
		}
	}
}

// WithDialControl checks the resolved address of every probe's dial, after the
// scanner's own target checks. It applies to the default prober only.
func WithDialControl(control func(network, address string, c syscall.RawConn) error) Option {
	return func(c *config) { c.dialControl = control }
}

// WithWorkers sets the maximum number of concurrent handshakes (default 16).
func WithWorkers(n int) Option {
	return func(c *config) {
		if n > 0 {
			c.workers = n
		}
	}
}

// WithQueue sets the bounded queue depth (default 256).
func WithQueue(n int) Option {
	return func(c *config) {
		if n >= 0 {
			c.queue = n
		}
	}
}

// WithBackoff sets the wait before retrying a back-pressured submission
// (default 5ms).
func WithBackoff(d time.Duration) Option {
	return func(c *config) {
		if d > 0 {
			c.backoff = d
		}
	}
}

// WithAllowRFC1918Targets permits RFC1918 targets while still blocking loopback,
// link-local metadata, multicast, unspecified, CGNAT, and IPv6 unique-local ranges.
func WithAllowRFC1918Targets(allow bool) Option {
	return func(c *config) {
		c.allowRFC1918 = allow
	}
}

// WithAllowLoopbackTargets permits loopback targets for tests and explicit
// localhost diagnostics. Production discovery should leave this false.
func WithAllowLoopbackTargets(allow bool) Option {
	return func(c *config) {
		c.allowLoopback = allow
	}
}

// WithBlockedTargetHook installs an audit hook for skipped reserved targets.
func WithBlockedTargetHook(h BlockedTargetHook) Option {
	return func(c *config) {
		c.blockedHook = h
	}
}

// Scanner discovers SSH host keys over network ranges using a bounded pool.
type Scanner struct {
	sink          sshinv.Sink
	prober        Prober
	allKeys       func(ctx context.Context, addr string) ([]sshinv.Found, error)
	pool          *bulkhead.Pool
	backoff       time.Duration
	allowRFC1918  bool
	allowLoopback bool
	blockedHook   BlockedTargetHook
}

// New builds a Scanner that records discoveries to sink.
func New(sink sshinv.Sink, opts ...Option) *Scanner {
	cfg := config{prober: DefaultProber, workers: 16, queue: 256, backoff: 5 * time.Millisecond}
	for _, o := range opts {
		o(&cfg)
	}
	if cfg.dialControl != nil && !cfg.injected {
		dial := sshprobe.WithDialControl(reservedRangeControl(cfg.allowRFC1918, cfg.allowLoopback, cfg.dialControl))
		cfg.prober = func(ctx context.Context, addr string) (sshinv.Found, error) { return hostKeyProbe(ctx, addr, dial) }
		cfg.allKeys = func(ctx context.Context, addr string) ([]sshinv.Found, error) { return allHostKeys(ctx, addr, dial) }
	} else if !cfg.injected {
		cfg.allKeys = func(ctx context.Context, addr string) ([]sshinv.Found, error) { return allHostKeys(ctx, addr) }
	}
	return &Scanner{
		sink:          sink,
		prober:        cfg.prober,
		allKeys:       cfg.allKeys,
		pool:          bulkhead.New(bulkhead.Config{Name: "ssh-scan", Workers: cfg.workers, Queue: cfg.queue}),
		backoff:       cfg.backoff,
		allowRFC1918:  cfg.allowRFC1918,
		allowLoopback: cfg.allowLoopback,
		blockedHook:   cfg.blockedHook,
	}
}

// Close drains in-flight probes and shuts the pool down.
func (s *Scanner) Close() { s.pool.Close() }

// Stats exposes the pool's bounded capacity and counters.
func (s *Scanner) Stats() bulkhead.Stats { return s.pool.Stats() }

// Scan probes each target, recording every host key it discovers. Work is bounded
// by the pool's workers; a full queue throttles the producer rather than dropping
// targets. Scan blocks until all submitted probes complete.
func (s *Scanner) Scan(ctx context.Context, targets []string) Report {
	rep := Report{Targets: len(targets), TargetResults: make([]TargetResult, 0, len(targets))}
	var wg sync.WaitGroup
	var mu sync.Mutex
	outcome := func(addr, status, detail string, keys int) {
		mu.Lock()
		defer mu.Unlock()
		switch status {
		case TargetSucceeded:
			// A server that offers three host keys is three discoveries.
			rep.Discovered += keys
		case TargetFailed:
			rep.Failed++
		case TargetBlocked:
			rep.Blocked++
		case TargetRejected:
			rep.Rejected++
		}
		rep.TargetResults = append(rep.TargetResults, TargetResult{Kind: TargetKindSSH, Target: addr, Status: status, Error: detail})
	}

	for _, addr := range targets {
		if blocked, ok := s.blockedTarget(addr); ok {
			if s.blockedHook != nil {
				s.blockedHook(ctx, blocked)
			}
			outcome(addr, TargetBlocked, blocked.Reason, 0)
			continue
		}
		if ctx.Err() != nil {
			outcome(addr, TargetRejected, "scan canceled before the probe was submitted", 0)
			continue
		}
		addr := addr
		wg.Add(1)
		task := func() {
			defer wg.Done()
			keys, err := s.probeAndRecord(ctx, addr)
			if errors.Is(err, ErrReservedRange) {
				if s.blockedHook != nil {
					s.blockedHook(ctx, BlockedTarget{Address: addr, Reason: err.Error()})
				}
				outcome(addr, TargetBlocked, err.Error(), 0)
			} else if err != nil {
				outcome(addr, TargetFailed, err.Error(), 0)
			} else {
				outcome(addr, TargetSucceeded, "", keys)
			}
		}
		if err := s.submit(ctx, task); err != nil {
			wg.Done()
			outcome(addr, TargetRejected, err.Error(), 0)
		}
	}

	wg.Wait()
	sort.Slice(rep.TargetResults, func(i, j int) bool { return rep.TargetResults[i].Target < rep.TargetResults[j].Target })
	return rep
}

// probeAndRecord records every host key the server offers when the scanner probes for them all,
// and the one key a custom prober returns otherwise. It returns how many keys it recorded.
func (s *Scanner) probeAndRecord(ctx context.Context, addr string) (int, error) {
	var keys []sshinv.Found
	if s.allKeys != nil {
		found, err := s.allKeys(ctx, addr)
		if err != nil {
			return 0, err
		}
		keys = found
	} else {
		found, err := s.prober(ctx, addr)
		if err != nil {
			return 0, err
		}
		keys = []sshinv.Found{found}
	}
	for _, key := range keys {
		if err := s.sink.Record(ctx, key); err != nil {
			return 0, err
		}
	}
	return len(keys), nil
}

func (s *Scanner) blockedTarget(addr string) (BlockedTarget, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return BlockedTarget{}, false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return BlockedTarget{}, false
	}
	if s.allowLoopback && ip.IsLoopback() {
		return BlockedTarget{}, false
	}
	if netsec.BlockedIPWithOptions(ip, netsec.BlockedIPOptions{AllowRFC1918: s.allowRFC1918}) {
		return BlockedTarget{Address: addr, Reason: fmt.Sprintf("reserved IP %s blocked by SSRF guard", ip.String())}, true
	}
	return BlockedTarget{}, false
}

func (s *Scanner) submit(ctx context.Context, task func()) error {
	for {
		err := s.pool.Submit(task)
		if err == nil {
			return nil
		}
		var rj *bulkhead.Rejected
		if !errors.As(err, &rj) || !rj.Retryable() {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(s.backoff):
		}
	}
}

// ErrReservedRange is returned by the dial control when a hostname resolved
// into a range the scan may not probe; match it with errors.Is (C0553).
var ErrReservedRange = errors.New("scan: resolved address is in a blocked reserved range")

// reservedRangeControl applies the scan's reserved-range policy to the address
// a dial actually resolved to (C0553): a hostname target is judged like a
// literal IP, with the same RFC1918 and loopback toggles, and the ranges no
// toggle lifts stay blocked. next, the caller's control, runs after it.
func reservedRangeControl(allowRFC1918, allowLoopback bool, next func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return errors.New("scan: unreadable dial address")
		}
		ip := net.ParseIP(host)
		if ip == nil || (!allowLoopback || !ip.IsLoopback()) && netsec.BlockedIPWithOptions(ip, netsec.BlockedIPOptions{AllowRFC1918: allowRFC1918}) {
			return ErrReservedRange
		}
		if next != nil {
			return next(network, address, c)
		}
		return nil
	}
}
