// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/observe"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

// Passive network crypto observer (X1). An agent holding the observer role
// watches an interface and reports what each connection's handshake states in
// the clear; the server refuses observations from any other agent.
var (
	observeInterface = flag.String("observe-interface", "",
		"network interface (a mirror or span port, or this host's interface) whose connections' handshakes the agent observes passively; needs the observer role and, on Linux, CAP_NET_RAW. Only handshake metadata is kept, never payload")
	observePorts = flag.String("observe-ports", "443,8443,636,993,995,465,22,80,389,5432,3306,25,587,143,110",
		"comma-separated server ports whose connections are observed, TCP and UDP (QUIC, DTLS) alike (at most 32)")
	observeMaxFlows = flag.Int("observe-max-flows", 2048,
		"connections followed at once; more are counted and skipped, never buffered")
	observeReportInterval = flag.Duration("observe-report-interval", time.Minute,
		"how often the observer reports what it saw")
	observePcap = flag.String("observe-pcap", "",
		"a saved capture (classic pcap, as tcpdump -w writes, or pcapng, as Wireshark and dumpcap write) whose connections' handshakes the agent reads once at start and reports like an interface's, under interface pcap:<file name>; needs the observer role. Only handshake metadata is kept")
	observeHoldSegments = flag.Int("observe-hold-segments", observe.DefaultMaxHeldSegments,
		"segments each direction of a connection holds while it waits for a missing one, 1 to 1024; the held bytes stay within the 16 KiB the observer reads either way")
)

// observerSourceKind is the inventory source kind observations are reported under.
const observerSourceKind = "network-observer"

// startObserver begins passive observation when it is configured and the
// agent holds the observer role; the returned function stops it.
func startObserver(ctx context.Context, a *agent.Agent, ch agent.ChannelClient) func() {
	if path := strings.TrimSpace(*observePcap); path != "" {
		if !agentCarriesRole(a.Roles(), mtls.AgentRoleObserver) {
			fmt.Fprintln(os.Stderr, "trstctl-agent: --observe-pcap needs the observer role; this agent was not granted it, so the capture is not read")
		} else if err := reportCapture(ctx, a, ch, path); err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: observer capture:", err)
		}
	}
	iface := strings.TrimSpace(*observeInterface)
	if iface == "" {
		return func() {}
	}
	if !agentCarriesRole(a.Roles(), mtls.AgentRoleObserver) {
		fmt.Fprintln(os.Stderr, "trstctl-agent: --observe-interface needs the observer role; this agent was not granted it, so nothing is observed")
		return func() {}
	}
	ports, err := parsePorts(*observePorts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: observer:", err)
		return func() {}
	}
	agg := observe.NewAggregate(4096)
	asm := observe.NewAssembler(ports, *observeMaxFlows, 30*time.Second, agg.Add)
	if err := asm.SetMaxHeldSegments(*observeHoldSegments); err != nil {
		fmt.Fprintln(os.Stderr, "trstctl-agent: observer:", err)
		return func() {}
	}
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		err := observe.Capture(ctx, iface, ports, 2048, asm)
		if err != nil {
			cancel() // do not report a possibly interrupted assembler
			fmt.Fprintln(os.Stderr, "trstctl-agent: observer stopped:", err)
		}
	}()
	go func() {
		ticker := time.NewTicker(*observeReportInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := reportObservations(ctx, a, ch, iface, agg, asm.Stats()); err != nil {
					fmt.Fprintln(os.Stderr, "trstctl-agent: observation report failed:", err)
				}
			}
		}
	}()
	return cancel
}

// captureObservations reads a saved capture (X1-L3; pcapng too, X1-L3R) for
// the watched ports and returns what its connections' handshakes stated,
// aggregated as an interface's would be, with the assembler's counters. The
// hold is --observe-hold-segments, as on an interface.
func captureObservations(path string, ports []uint16, maxFlows int) ([]observe.Item, observe.Stats, uint64, error) {
	agg := observe.NewAggregate(4096)
	asm := observe.NewAssembler(ports, maxFlows, 30*time.Second, agg.Add)
	if err := asm.SetMaxHeldSegments(*observeHoldSegments); err != nil {
		return nil, observe.Stats{}, 0, err
	}
	f, err := os.Open(path) // #nosec G304 -- the operator names the capture file on the command line (CWE-22)
	if err != nil {
		return nil, observe.Stats{}, 0, err
	}
	defer func() { _ = f.Close() }()
	if _, err := observe.ReplayPcap(f, asm); err != nil {
		return nil, observe.Stats{}, 0, err
	}
	asm.Flush(time.Now())
	items, dropped := agg.Changed()
	return items, asm.Stats(), dropped, nil
}

// reportCapture reports a saved capture's observations once.
func reportCapture(ctx context.Context, a *agent.Agent, ch agent.ChannelClient, path string) error {
	ports, err := parsePorts(*observePorts)
	if err != nil {
		return err
	}
	items, stats, dropped, err := captureObservations(path, ports, *observeMaxFlows)
	if err != nil {
		return err
	}
	if len(items) == 0 {
		fmt.Printf("trstctl-agent: capture %s held no handshake on the watched ports\n", path)
		return nil
	}
	cpu, heap := observe.Footprint()
	findings := observationFindings("pcap:"+filepath.Base(path), items, stats, dropped, footprint{cpuSeconds: cpu, heapBytes: heap})
	resp, err := a.ReportInventory(ctx, ch, observerSourceKind, findings)
	if err != nil {
		return err
	}
	fmt.Printf("trstctl-agent: reported %d observations from capture %s (run %s, rejected %d)\n", resp.Recorded, path, resp.RunID, resp.Rejected)
	return nil
}

func parsePorts(raw string) ([]uint16, error) {
	var ports []uint16
	for _, field := range splitList(raw) {
		p, err := strconv.ParseUint(field, 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("observe port %q is not a TCP port", field)
		}
		ports = append(ports, uint16(p))
	}
	if len(ports) == 0 || len(ports) > observe.MaxWatchedPorts {
		return nil, fmt.Errorf("observe ports: give 1 to %d ports", observe.MaxWatchedPorts)
	}
	return ports, nil
}

func reportObservations(ctx context.Context, a inventoryReporter, ch agent.ChannelClient, iface string, agg *observe.Aggregate, stats observe.Stats) error {
	items, dropped := agg.Changed()
	if len(items) == 0 {
		return nil
	}
	cpu, heap := observe.Footprint()
	// The control plane takes at most observerReportBatch findings in one
	// report and refuses a whole report for one bad value, so items go in
	// batches, and the items of a batch that failed are marked changed again
	// to be sent with the next report rather than lost.
	for start := 0; start < len(items); start += observerReportBatch {
		batch := items[start:min(len(items), start+observerReportBatch)]
		findings := observationFindings(iface, batch, stats, dropped, footprint{cpuSeconds: cpu, heapBytes: heap})
		resp, err := a.ReportInventory(ctx, ch, observerSourceKind, findings)
		if err != nil {
			agg.Requeue(items[start:])
			return err
		}
		fmt.Printf("trstctl-agent: reported %d observations (run %s, rejected %d)\n", resp.Recorded, resp.RunID, resp.Rejected)
	}
	return nil
}

// observerReportBatch is how many items go in one report; the control plane's
// limit is 1000 findings.
const observerReportBatch = 500

// footprint is the observer process's own cost, reported with every batch so
// the budget is visible next to what was observed.
type footprint struct {
	cpuSeconds float64
	heapBytes  uint64
}

// observationFindings turns aggregated items into inventory findings: one per
// endpoint and handshake facts, never payload.
func observationFindings(iface string, items []observe.Item, stats observe.Stats, dropped uint64, cost footprint) []agent.InventoryFinding {
	out := make([]agent.InventoryFinding, 0, len(items))
	for _, item := range items {
		obs := item.Obs
		meta := map[string]string{
			"interface":   iface,
			"server":      item.Server.String(),
			"protocol":    obs.Protocol,
			"connections": strconv.FormatUint(item.Connections, 10),
			"clients":     strconv.Itoa(item.Clients),
			// X1-L7: past 256 distinct clients the count is an estimate.
			"clients_estimated": strconv.FormatBool(item.ClientsEstimated),
			"first_seen":        item.FirstSeen.UTC().Format(time.RFC3339),
			"last_seen":         item.LastSeen.UTC().Format(time.RFC3339),
			"payload_stored":    "false",
			"pq_hybrid":         strconv.FormatBool(obs.PQHybrid()),
			"observer_flows":    strconv.Itoa(stats.ActiveFlows),
			// X1-L2R: fragments of datagrams the observer gave up on count too.
			"observer_drops": strconv.FormatUint(stats.TableFull+stats.OutOfOrder+stats.FragmentsDropped+dropped, 10),
			// X1-L3R: gaps that never filled, read past at the next TLS record.
			"observer_resynced": strconv.FormatUint(stats.Resynced, 10),
			// X1-L4R: address pairs joined to a QUIC connection by its connection IDs.
			"observer_paths_followed": strconv.FormatUint(stats.PathsFollowed, 10),
			"observer_cpu_s":          strconv.FormatFloat(cost.cpuSeconds, 'f', 3, 64),
			"observer_heap_b":         strconv.FormatUint(cost.heapBytes, 10),
		}
		risk := 30
		fingerprint := ""
		switch item.Kind {
		case "plaintext_protocol":
			meta["plaintext_kind"] = obs.PlaintextKind
			risk = 90
		case "ssh_kex":
			meta["kex_algorithm"], meta["host_key_algorithm"], meta["ssh_cipher"] = obs.KexAlgorithm, obs.HostKeyAlgorithm, obs.SSHCipher
			meta["ssh_server"] = obs.SSHServer
			if obs.PQHybrid() {
				risk = 10
			}
		default:
			meta["tls_version"], meta["cipher_suite"], meta["group"] = obs.TLSVersion, obs.CipherSuite, obs.Group
			meta["server_name"] = obs.ServerName
			meta["certificate_visible"] = strconv.FormatBool(item.Certificate != nil)
			if obs.Upgrade != "" {
				meta["upgrade"] = obs.Upgrade // X1-L4: TLS reached by STARTTLS or a database's request
			}
			if c := item.Certificate; c != nil {
				fingerprint = c.SHA256
				meta["certificate_key_algorithm"] = c.KeyAlgorithm
				meta["certificate_key_bits"] = strconv.Itoa(c.PublicKeyBits)
				meta["certificate_not_after"] = c.NotAfter.Format(time.RFC3339)
			}
			switch {
			case obs.TLSVersion != "TLSv1.2" && obs.TLSVersion != "TLSv1.3":
				risk = 70
			case obs.PQHybrid():
				risk = 10
			}
		}
		out = append(out, agent.InventoryFinding{
			Kind: item.Kind, Ref: item.Ref, Provenance: observerSourceKind + ":" + iface,
			Fingerprint: fingerprint, RiskScore: risk, Metadata: meta,
		})
	}
	return out
}
