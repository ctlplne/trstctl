// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/discovery"
	"trstctl.com/trstctl/internal/agent/sessionobserve"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// Host TLS session observer (X5). An agent holding the session-observer role
// and started with --observe-tls-sessions attaches probes to this host's
// OpenSSL 3 libraries and reports what each TLS handshake on the host
// negotiated, with the peer's certificate; the server refuses these reports
// from any other agent, and the agent detaches the probes as soon as a
// renewed certificate no longer carries the role.
var (
	observeTLSSessions = flag.Bool("observe-tls-sessions", false,
		"attach probes to this host's OpenSSL 3 libraries and report each TLS handshake's version, cipher suite, key-exchange group and peer certificate; needs the session-observer role, Linux 5.17 or later on x86-64 or arm64, BPF privileges (CAP_BPF and CAP_PERFMON) and the host PID namespace. Only handshake metadata is read, never application data")
	observeTLSLibraries = flag.String("observe-tls-libraries", "",
		"the libssl.so.3 and libcrypto.so.3 to probe, as LIBSSL,LIBCRYPTO (default: the pair found in the usual library directories)")
	observeTLSReportInterval = flag.Duration("observe-tls-report-interval", time.Minute,
		"how often the session observer reports what it saw")
)

// sessionRoleCheck is how often the observer rechecks the agent's roles.
const sessionRoleCheck = 5 * time.Second

// sessionObserver is what the agent keeps attached: the probes.
type sessionObserver interface {
	// Fill adds what the probes counted in the kernel to the statistics.
	Fill(*sessionobserve.Stats)
	// ThreadExitCleanup reports whether a thread that exits has its probe
	// state removed at once (false: it is evicted when the tables fill).
	ThreadExitCleanup() bool
	Close() error
}

// sessionObserverStatusKind is the finding an agent sends when its probes
// lost events in an interval that completed no session, so a blackout is
// visible on the control plane and not only in the agent's log (C0271).
const sessionObserverStatusKind = "tls_session_observer_status"

// startSessionObserver begins host session observation when it is configured;
// the returned function stops it.
func startSessionObserver(ctx context.Context, a *agent.Agent, ch agent.ChannelClient) func() {
	if !*observeTLSSessions {
		return func() {}
	}
	libs, err := sessionLibraries(*observeTLSLibraries)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: session observer:", err)
		return func() {}
	}
	open := func(asm *sessionobserve.Assembler) (sessionObserver, error) { return sessionobserve.Open(libs, asm) }
	report := func(ctx context.Context, findings []agent.InventoryFinding) error {
		resp, err := a.ReportInventory(ctx, ch, discovery.SourceTLSSessionObserver, findings)
		if err != nil {
			return err
		}
		fmt.Printf("trstctl-agent: reported %d TLS sessions (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
		return nil
	}
	return runSessionObserver(ctx, a.Roles, open, report, *observeTLSReportInterval, sessionRoleCheck, os.Stderr)
}

func sessionLibraries(raw string) (sessionobserve.Libraries, error) {
	if strings.TrimSpace(raw) == "" {
		return sessionobserve.DefaultLibraries()
	}
	parts := splitList(raw)
	if len(parts) != 2 {
		return sessionobserve.Libraries{}, errors.New("--observe-tls-libraries takes LIBSSL,LIBCRYPTO")
	}
	return sessionobserve.Libraries{SSL: parts[0], Crypto: parts[1]}, nil
}

// runSessionObserver refuses without the session-observer role; with it, it
// attaches the probes, reports what they saw every interval, and detaches them
// once a role check finds the role gone. The returned function detaches them
// and waits for the loop.
func runSessionObserver(ctx context.Context, roles func() []string, open func(*sessionobserve.Assembler) (sessionObserver, error),
	report func(context.Context, []agent.InventoryFinding) error, interval, roleCheck time.Duration, log io.Writer) func() {
	say := func(a ...any) { _, _ = fmt.Fprintln(log, a...) }
	if !agentCarriesRole(roles(), mtls.AgentRoleSessionObserver) {
		say("trstctl-agent: --observe-tls-sessions needs the session-observer role; this agent was not granted it, so no probe is attached")
		return func() {}
	}
	roleGone := func() bool {
		if agentCarriesRole(roles(), mtls.AgentRoleSessionObserver) {
			return false
		}
		say("trstctl-agent: this agent's certificate no longer carries the session-observer role; the probes are detached")
		return true
	}
	agg := sessionobserve.NewAggregate(4096)
	asm := sessionobserve.NewAssembler(4096, agg.Add)
	obs, err := open(asm)
	if err != nil {
		say("trstctl-agent: session observer:", err)
		return func() {}
	}
	if !obs.ThreadExitCleanup() {
		say("trstctl-agent: session observer: this kernel does not offer the thread-exit tracepoint; a thread's probe state is removed when the tables fill instead of when it exits")
	}
	ctx, cancel := context.WithCancel(ctx)
	var once sync.Once
	detach := func() {
		once.Do(func() {
			if err := obs.Close(); err != nil {
				say("trstctl-agent: session observer: detach:", err)
			}
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer detach()
		reports := time.NewTicker(interval)
		defer reports.Stop()
		checks := time.NewTicker(roleCheck)
		defer checks.Stop()
		var loggedDrops uint64
		for {
			select {
			case <-ctx.Done():
				return
			case <-checks.C:
				if roleGone() {
					return
				}
			case <-reports.C:
				if roleGone() {
					return
				}
				items, dropped := agg.Changed()
				stats := asm.Stats()
				obs.Fill(&stats)
				if len(items) == 0 {
					// C0271: drop counters otherwise ride only on a changed
					// item, so a blackout would be silent. Say it on the agent
					// and tell the control plane.
					if total := stats.Lost() + dropped; total > loggedDrops {
						loggedDrops = total
						say(fmt.Sprintf("trstctl-agent: TLS session observer is losing events and reported no sessions this interval (ring drops %d, gaps %d, table full %d, out of step %d, probe table drops %d, rate limited %d, refused items %d)",
							stats.RingDrops, stats.Gaps, stats.TableFull, stats.OutOfStep, stats.ProbeTableDrops, stats.RateLimited, dropped))
						if err := report(ctx, []agent.InventoryFinding{sessionObserverStatus(stats, dropped)}); err != nil {
							say("trstctl-agent: TLS session observer status report failed:", err)
						}
					}
					continue
				}
				if err := report(ctx, sessionFindings(items, stats, dropped)); err != nil {
					say("trstctl-agent: TLS session report failed:", err)
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// sessionObserverStatus is the one finding that says the observer lost events:
// counters only, under a fixed reference so each report replaces the last.
func sessionObserverStatus(stats sessionobserve.Stats, dropped uint64) agent.InventoryFinding {
	n := func(v uint64) string { return strconv.FormatUint(v, 10) }
	return agent.InventoryFinding{
		Kind: sessionObserverStatusKind, Ref: "tls-session-observer|status", Provenance: discovery.SourceTLSSessionObserver + ":status", RiskScore: 50,
		Metadata: map[string]string{
			"observer_drops":    n(stats.Lost() + dropped),
			"ring_drops":        n(stats.RingDrops),
			"gaps":              n(stats.Gaps),
			"table_full":        n(stats.TableFull),
			"out_of_step":       n(stats.OutOfStep),
			"probe_table_drops": n(stats.ProbeTableDrops),
			"rate_limited":      n(stats.RateLimited),
			"identity_changed":  n(stats.IdentityChanged),
			"refused_items":     n(dropped),
			"sessions":          n(stats.Sessions),
		},
	}
}

// sessionFindings turns aggregated sessions into inventory findings: one per
// process, side, server name, negotiated facts and peer certificate.
func sessionFindings(items []sessionobserve.Item, stats sessionobserve.Stats, dropped uint64) []agent.InventoryFinding {
	drops := stats.Lost() + dropped
	out := make([]agent.InventoryFinding, 0, len(items))
	for _, item := range items {
		obs := item.Obs
		meta := map[string]string{
			"process":                  item.Process,
			"executable":               item.Executable,
			"uid":                      strconv.FormatUint(uint64(item.UID), 10),
			"cgroup":                   item.CgroupPath,
			"cgroup_id":                strconv.FormatUint(item.Cgroup, 10),
			"side":                     item.Side,
			"protocol":                 "tls",
			"tls_version":              obs.TLSVersion,
			"cipher_suite":             obs.CipherSuite,
			"group":                    obs.Group,
			"offered_groups":           strings.Join(obs.OfferedGroups, ","),
			"server_name":              obs.ServerName,
			"hello_retry":              strconv.FormatBool(item.HelloRetry),
			"sessions":                 strconv.FormatUint(item.Sessions, 10),
			"first_seen":               item.FirstSeen.UTC().Format(time.RFC3339),
			"last_seen":                item.LastSeen.UTC().Format(time.RFC3339),
			"application_data_read":    "false",
			"pq_hybrid":                strconv.FormatBool(obs.PQHybrid()),
			"peer_certificate_visible": strconv.FormatBool(item.Peer != nil),
			"observer_drops":           strconv.FormatUint(drops, 10),
		}
		fingerprint := ""
		if p := item.Peer; p != nil {
			fingerprint = p.SHA256
			meta["peer_certificate_key_algorithm"] = p.KeyAlgorithm
			meta["peer_certificate_key_bits"] = strconv.Itoa(p.PublicKeyBits)
			meta["peer_certificate_not_after"] = p.NotAfter.Format(time.RFC3339)
		}
		risk := 30
		switch {
		case obs.TLSVersion != "TLSv1.2" && obs.TLSVersion != "TLSv1.3":
			risk = 70
		case obs.PQHybrid():
			risk = 10
		}
		who := item.Executable
		if who == "" {
			who = item.Process
		}
		out = append(out, agent.InventoryFinding{
			Kind: "tls_session", Ref: item.Ref, Provenance: discovery.SourceTLSSessionObserver + ":" + who,
			Fingerprint: fingerprint, RiskScore: risk, Metadata: meta,
		})
	}
	return out
}
