// SPDX-License-Identifier: BUSL-1.1

// Package ctmonitor watches Certificate Transparency logs (RFC 6962) for
// certificates issued for an organization's domains and raises an alert on any
// it did not expect — shadow IT, a rogue CA, or a compromised internal issuer
// (F17). It is the network watcher half of CT monitoring; certificate parsing
// stays behind the crypto boundary (internal/crypto/ctlog), so this package
// imports no crypto.
//
// Each log is polled incrementally from a checkpoint (the next tree index to
// read). Certificates whose names match a watched domain and that are not
// already known to the inventory are reported as Findings and raised on the
// shared notification surface (notify.DestinationCTLog), the same surface
// expiration alerts use. Polling multiple logs is bounded by a worker pool
// (AN-7).
package ctmonitor

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/bulkhead"
	"trstctl.com/trstctl/internal/crypto/ctlog"
	"trstctl.com/trstctl/internal/keyposture"
)

// defaultMaxBatch bounds how many entries a single Poll reads from a log.
const defaultMaxBatch = 256

// LogState is a CT log and how far it has been read. Checkpoint is the next tree
// index to fetch; callers persist it between polls.
type LogState struct {
	URL        string
	Checkpoint int64
}

const (
	LogPollSucceeded = "succeeded"
	LogPollFailed    = "failed"
)

// LogPollResult is the outcome of exactly one configured log. Error is bounded
// again before durable storage; it exists here so the served run can distinguish
// partial progress from an all-log failure.
type LogPollResult struct {
	URL        string
	Checkpoint int64
	Status     string
	Error      string
}

// Finding is one unexpected certificate observed in a CT log.
type Finding struct {
	LogURL string
	// Logs are all the logs in which this poll round saw the certificate, LogURL first. A
	// certificate in two logs, or as a precertificate and a certificate, is one finding to alert on.
	Logs        []string
	Index       int64
	Subject     string
	Issuer      string
	Serial      string
	Fingerprint string
	DNSNames    []string
	// IPAddresses are the certificate's IP address names (N10-L2).
	IPAddresses   []string
	NotAfter      time.Time
	MatchedDomain string
	// AuthorityKeyID and Posture are the issuer's key identifier and the key
	// verdict (weak key, distrusted issuer) rated from the logged certificate
	// while its bytes were at hand (Part 4).
	AuthorityKeyID string
	Posture        keyposture.Verdict
	// RSASPKI is the hit's RSA public key (keyposture.MetaRSASPKI), for the
	// batch-GCD audit; empty for other keys or when the log gave no bytes.
	RSASPKI string
}

// Fetcher reads RFC 6962 logs. Entries returns the entries in [start, end).
type Fetcher interface {
	TreeSize(ctx context.Context, logURL string) (int64, error)
	Entries(ctx context.Context, logURL string, start, end int64) ([]ctlog.Entry, error)
}

// KnownGood decides whether a logged certificate is expected (already known to
// the inventory or otherwise sanctioned), in which case it raises no alert.
type KnownGood interface {
	IsKnown(ctx context.Context, tenantID string, e ctlog.Entry) (bool, error)
}

// KnownGoodFunc adapts a function to KnownGood.
type KnownGoodFunc func(ctx context.Context, tenantID string, e ctlog.Entry) (bool, error)

// IsKnown calls f.
func (f KnownGoodFunc) IsKnown(ctx context.Context, tenantID string, e ctlog.Entry) (bool, error) {
	return f(ctx, tenantID, e)
}

// Alerter receives a Finding for an unexpected certificate and surfaces it.
type Alerter interface {
	Raise(ctx context.Context, tenantID string, f Finding) error
}

// MemoryAlerter records raised findings in memory; used in tests.
type MemoryAlerter struct {
	mu     sync.Mutex
	raised []Finding
}

// NewMemoryAlerter returns an empty in-memory alerter.
func NewMemoryAlerter() *MemoryAlerter { return &MemoryAlerter{} }

// Raise records the finding.
func (a *MemoryAlerter) Raise(_ context.Context, _ string, f Finding) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.raised = append(a.raised, f)
	return nil
}

// Raised returns a copy of the findings raised so far.
func (a *MemoryAlerter) Raised() []Finding {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Finding, len(a.raised))
	copy(out, a.raised)
	return out
}

// Config configures a Monitor.
type Config struct {
	// WatchedDomains are the organization's domains to watch (subdomains
	// match) and IP addresses or CIDR ranges, matched against a certificate's
	// IP address names (N10-L2).
	WatchedDomains []string
	MaxBatch       int // max entries per Poll (default 256)
}

// Option configures a Monitor.
type Option func(*Monitor)

// WithWorkers sets the concurrency of PollAll across logs (default 8).
func WithWorkers(n int) Option {
	return func(m *Monitor) {
		if n > 0 {
			m.workers = n
		}
	}
}

// WithQueue sets PollAll's bounded queue depth (default 64).
func WithQueue(n int) Option {
	return func(m *Monitor) {
		if n >= 0 {
			m.queue = n
		}
	}
}

// WithBackoff sets the wait before retrying a back-pressured submission.
func WithBackoff(d time.Duration) Option {
	return func(m *Monitor) {
		if d > 0 {
			m.backoff = d
		}
	}
}

// Monitor watches CT logs and raises alerts on unexpected issuance.
type Monitor struct {
	fetch   Fetcher
	known   KnownGood
	alert   Alerter
	cfg     Config
	workers int
	queue   int
	backoff time.Duration
}

// New builds a Monitor over the given fetcher, known-good check, and alerter.
func New(fetch Fetcher, known KnownGood, alert Alerter, cfg Config, opts ...Option) *Monitor {
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = defaultMaxBatch
	}
	m := &Monitor{
		fetch: fetch, known: known, alert: alert, cfg: cfg,
		workers: 8, queue: 64, backoff: 5 * time.Millisecond,
	}
	for _, o := range opts {
		o(m)
	}
	return m
}

// Poll reads the new entries of one log since its checkpoint, raises an alert on
// each unexpected certificate for a watched domain, and returns the advanced log
// state and the findings. It reads at most Config.MaxBatch entries per call, so
// a backlog is drained over successive polls.
func (m *Monitor) Poll(ctx context.Context, tenantID string, log LogState) (LogState, []Finding, error) {
	state, findings, err := m.poll(ctx, tenantID, log)
	if err != nil {
		return log, nil, err
	}
	for _, f := range findings {
		if err := m.alert.Raise(ctx, tenantID, f); err != nil {
			return log, nil, err
		}
	}
	return state, findings, nil
}

// poll is Poll without the alerts, so that PollAllDetailed can raise one alert for a certificate
// that several logs hold.
func (m *Monitor) poll(ctx context.Context, tenantID string, log LogState) (LogState, []Finding, error) {
	size, err := m.fetch.TreeSize(ctx, log.URL)
	if err != nil {
		return log, nil, err
	}
	start := log.Checkpoint
	if start < 0 {
		start = 0
	}
	if size <= start {
		return LogState{URL: log.URL, Checkpoint: start}, nil, nil
	}
	end := size
	if end-start > int64(m.cfg.MaxBatch) {
		end = start + int64(m.cfg.MaxBatch)
	}

	entries, err := m.fetch.Entries(ctx, log.URL, start, end)
	if err != nil {
		return log, nil, err
	}
	if int64(len(entries)) > end-start {
		return log, nil, fmt.Errorf("ctmonitor: log returned more entries than requested")
	}
	if len(entries) == 0 {
		return log, nil, fmt.Errorf("ctmonitor: log returned no entries for a nonempty window")
	}
	for i, entry := range entries {
		if entry.Index != start+int64(i) {
			return log, nil, fmt.Errorf("ctmonitor: log entries are not contiguous from checkpoint %d", start)
		}
	}
	next := start + int64(len(entries))

	var findings []Finding
	for _, e := range entries {
		domain, ok := matchWatched(e.DNSNames, e.IPAddresses, m.cfg.WatchedDomains)
		if !ok {
			continue
		}
		known, err := m.known.IsKnown(ctx, tenantID, e)
		if err != nil {
			return log, nil, err
		}
		if known {
			continue
		}
		f := Finding{
			LogURL: log.URL, Logs: []string{log.URL}, Index: e.Index, Subject: e.Subject, Issuer: e.Issuer,
			Serial: e.SerialHex, Fingerprint: e.FingerprintSHA256, DNSNames: e.DNSNames, IPAddresses: e.IPAddresses,
			NotAfter: e.NotAfter, MatchedDomain: domain, AuthorityKeyID: e.AuthorityKeyID,
		}
		// Rated only for the hits kept: a log batch can hold thousands of entries.
		if v, err := keyposture.RateCertificate(e.DER, nil); err == nil {
			f.Posture = v
			f.RSASPKI = keyposture.RSASPKIMetadata(e.DER)
		} else {
			f.Posture = keyposture.RateReportedIdentity("", e.FingerprintSHA256, e.AuthorityKeyID, e.Issuer)
		}
		findings = append(findings, f)
	}
	return LogState{URL: log.URL, Checkpoint: next}, findings, nil
}

// CertificateKey names the certificate a finding is about, whichever log holds it and whether it
// is the precertificate or the certificate: the issuer's key (or its name) and the serial number.
func CertificateKey(f Finding) string {
	return strings.ToLower(firstNonEmpty(f.AuthorityKeyID, f.Issuer)) + "\x00" + strings.ToLower(f.Serial)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

// raiseOnce raises one alert for each certificate among the findings, naming every log that holds
// it, and returns the error of each log whose alert could not be raised.
func (m *Monitor) raiseOnce(ctx context.Context, tenantID string, perLog [][]Finding) map[string]error {
	type group struct {
		first Finding
		logs  []string
	}
	groups := map[string]*group{}
	var order []string
	for _, findings := range perLog {
		for _, f := range findings {
			key := CertificateKey(f)
			g, ok := groups[key]
			if !ok {
				g = &group{first: f}
				groups[key] = g
				order = append(order, key)
			}
			if !slices.Contains(g.logs, f.LogURL) {
				g.logs = append(g.logs, f.LogURL)
			}
		}
	}
	failed := map[string]error{}
	for _, key := range order {
		g := groups[key]
		f := g.first
		f.Logs = g.logs
		if err := m.alert.Raise(ctx, tenantID, f); err != nil {
			for _, logURL := range g.logs {
				failed[logURL] = err
			}
		}
	}
	return failed
}

// PollAll polls every log on a bounded worker pool (AN-7) and returns the
// advanced states (in the input order) and the aggregated findings. The first
// error from any log is returned.
func (m *Monitor) PollAll(ctx context.Context, tenantID string, logs []LogState) ([]LogState, []Finding, error) {
	outcomes, findings, err := m.PollAllDetailed(ctx, tenantID, logs)
	states := make([]LogState, len(outcomes))
	for i, outcome := range outcomes {
		states[i] = LogState{URL: outcome.URL, Checkpoint: outcome.Checkpoint}
	}
	return states, findings, err
}

// PollAllDetailed polls every log and retains one ordered outcome per input.
// A peer failure never hides successful progress or findings from another log.
func (m *Monitor) PollAllDetailed(ctx context.Context, tenantID string, logs []LogState) ([]LogPollResult, []Finding, error) {
	pool := bulkhead.New(bulkhead.Config{Name: "ct-monitor", Workers: m.workers, Queue: m.queue})
	defer pool.Close()

	states := make([]LogState, len(logs))
	results := make([][]Finding, len(logs))
	errs := make([]error, len(logs))

	var wg sync.WaitGroup
	for i, lg := range logs {
		i, lg := i, lg
		wg.Add(1)
		task := func() {
			defer wg.Done()
			st, fs, err := m.poll(ctx, tenantID, lg)
			states[i] = st
			results[i] = fs
			errs[i] = err
		}
		if err := m.submit(ctx, pool, task); err != nil {
			wg.Done()
			states[i] = lg
			errs[i] = err
		}
	}
	wg.Wait()

	failed := m.raiseOnce(ctx, tenantID, results)
	var findings []Finding
	var pollErrs []error
	for i := range logs {
		if err := failed[logs[i].URL]; err != nil && errs[i] == nil {
			// The alert is part of reading the log: without it the log is read again.
			states[i], results[i], errs[i] = logs[i], nil, err
		}
		findings = append(findings, results[i]...)
		if errs[i] != nil {
			pollErrs = append(pollErrs, fmt.Errorf("%s: %w", logs[i].URL, errs[i]))
		}
	}
	outcomes := make([]LogPollResult, len(logs))
	for i, state := range states {
		outcomes[i] = LogPollResult{URL: logs[i].URL, Checkpoint: state.Checkpoint, Status: LogPollSucceeded}
		if errs[i] != nil {
			outcomes[i].Checkpoint = logs[i].Checkpoint
			outcomes[i].Status = LogPollFailed
			outcomes[i].Error = boundedPollDetail(errs[i].Error())
		}
	}
	return outcomes, findings, errors.Join(pollErrs...)
}

func boundedPollDetail(detail string) string {
	detail = strings.ToValidUTF8(strings.TrimSpace(detail), "�")
	if len(detail) <= 1024 {
		return detail
	}
	detail = detail[:1024]
	for !utf8.ValidString(detail) {
		detail = detail[:len(detail)-1]
	}
	return detail
}

// submit enqueues a task, waiting out backpressure rather than dropping a log.
func (m *Monitor) submit(ctx context.Context, pool *bulkhead.Pool, task func()) error {
	for {
		err := pool.Submit(task)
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
		case <-time.After(m.backoff):
		}
	}
}

// matchWatched returns the first watched entry a certificate's names cover:
// a domain one of its DNS names falls under, or an IP address or CIDR range
// one of its IP address names is in.
func matchWatched(dnsNames, ipAddresses, watched []string) (string, bool) {
	for _, d := range watched {
		if prefix, ok := WatchedIPPrefix(d); ok {
			for _, ip := range ipAddresses {
				if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && prefix.Contains(addr.Unmap()) {
					return d, true
				}
			}
			continue
		}
		for _, name := range dnsNames {
			if DomainMatch(name, d) {
				return d, true
			}
		}
	}
	return "", false
}

// WatchedIPPrefix reads a watched entry that is an IP address (its own /32
// or /128) or a CIDR range; ok is false for a domain.
func WatchedIPPrefix(watched string) (netip.Prefix, bool) {
	w := strings.TrimSpace(watched)
	if strings.Contains(w, "/") {
		prefix, err := netip.ParsePrefix(w)
		if err != nil {
			return netip.Prefix{}, false
		}
		return prefix.Masked(), true
	}
	addr, err := netip.ParseAddr(w)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

// DomainMatch reports whether a certificate DNS name falls under a watched
// domain: an exact match, a subdomain, or a wildcard covering the domain.
// Matching is case-insensitive and resistant to the "example.com.evil.net"
// suffix trick.
func DomainMatch(certName, watched string) bool {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(certName), "."))
	w := strings.ToLower(strings.TrimSpace(watched))
	if name == "" || w == "" {
		return false
	}
	wildcard := strings.HasPrefix(name, "*.")
	name = strings.TrimPrefix(name, "*.")
	if name == w || strings.HasSuffix(name, "."+w) {
		return true
	}
	// N0166: *.example.com also covers the watched host api.example.com,
	// exactly one label below the wildcard's base.
	if wildcard {
		if label, ok := strings.CutSuffix(w, "."+name); ok && label != "" && !strings.Contains(label, ".") {
			return true
		}
	}
	return false
}
