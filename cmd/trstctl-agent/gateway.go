// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/agent"
	"trstctl.com/trstctl/internal/agent/accessgateway"
	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/rdp"
	"trstctl.com/trstctl/internal/netsec"
)

var (
	accessGatewayDesktopHelper = flag.String("access-gateway-desktop-helper", "", "protected absolute path to the optional Linux native RDP helper; enables reviewed vaulted desktop sessions inside ticket/mTLS tunnels")
	accessGatewayDesktopLimit  = flag.Int("access-gateway-desktop-limit", 4, "maximum native desktop child processes across the gateway, 1–32")
	accessGatewayListen        = flag.String("access-gateway-listen", "",
		"serve brokered access sessions on this address (A254): clients connect through this agent to a database or "+
			"an SSH server, and it signs in with the session's credential (a database login, or a certificate for a key it "+
			"generates), which it holds in locked memory and never returns. "+
			"Requires the gateway role and access.gateway.session in the control plane's claimable job kinds; "+
			"it never carries MCP traffic. Empty disables it")
	accessGatewayHosts = flag.String("access-gateway-hosts", "",
		"comma-separated host names (or IPs) clients reach the access gateway by; each must be the host of a target's "+
			"gateway_address bound to this agent. Empty uses the host of --access-gateway-listen")
)

// gatewayServing is true while this agent's gateway listens. The heartbeat
// reports it, so the control plane never hands out a ticket for a gateway that
// is configured but not serving.
var gatewayServing atomic.Bool

// gatewayWanted reports whether this agent was asked to serve brokered access
// sessions and may: the flag is set and its certificate carries the gateway
// role. Serving needs no other role and no other flag.
func gatewayWanted(a *agent.Agent) bool {
	return strings.TrimSpace(*accessGatewayListen) != "" && agentCarriesRole(a.Roles(), mtls.AgentRoleGateway)
}

// validateGatewayListen refuses a listen address that is not host:port with a
// port from 1 to 65535, so a typo ends the start instead of a gateway that
// never listens.
func validateGatewayListen(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--access-gateway-listen %q is not a host:port address: %v", addr, err)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("--access-gateway-listen %q needs a port from 1 to 65535", addr)
	}
	return nil
}

// startGateway serves brokered access sessions when they are configured; the
// returned function stops it. A gateway that was asked for and cannot serve
// ends the start with the reason, because a gateway that is silently absent
// leaves every session opened for it unserved; one that no target uses yet waits.
// Its serving certificate is signed by the agent CA for the bound host names and
// renewed before it ends; caPEM (the agent channel's CA) verifies what comes back.
func startGateway(ctx context.Context, a *agent.Agent, ch relayChannel, caPEM []byte, databaseEgress *netsec.RelayEgress) (func(), error) {
	return startGatewayWhenBound(ctx, gatewayBindingRetry, os.Stderr, func() (func(), error) {
		return startGatewayNow(ctx, a, ch, caPEM, databaseEgress)
	})
}

// gatewayBindingRetry is how often a gateway that no target uses yet asks again.
const gatewayBindingRetry = 15 * time.Second

// gatewayHostNotBound is what the control plane says while no target uses the
// gateway's address (gatewayHostRefusal in internal/server). A target needs the
// agent's ID, so a new gateway starts before its first target exists.
const gatewayHostNotBound = "is not the address of a target bound to this gateway"

// startGatewayWhenBound runs start. While no target uses the gateway's address it
// says why, serves nothing and tries again, so the agent's other work goes on and
// nobody has to restart it. Any other failure of the first try ends the start.
func startGatewayWhenBound(ctx context.Context, every time.Duration, out io.Writer, start func() (func(), error)) (func(), error) {
	stop, err := start()
	if err == nil || !strings.Contains(err.Error(), gatewayHostNotBound) {
		return stop, err
	}
	said := ""
	say := func(err error) {
		reason := err.Error()
		if _, after, found := strings.Cut(reason, "desc = "); found {
			reason = after
		}
		if reason != said {
			_, _ = fmt.Fprintf(out, "trstctl-agent: the access gateway serves nothing yet and tries again every %s: %s\n", every, reason)
		}
		said = reason
	}
	say(err)
	waitCtx, cancel := context.WithCancel(ctx)
	var mu sync.Mutex
	var running func()
	go func() {
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-waitCtx.Done():
				return
			case <-ticker.C:
			}
			next, err := start()
			if err != nil {
				say(err)
				continue
			}
			mu.Lock()
			if waitCtx.Err() != nil {
				next()
			} else {
				running = next
			}
			mu.Unlock()
			return
		}
	}()
	return func() {
		cancel()
		mu.Lock()
		defer mu.Unlock()
		if running != nil {
			running()
		}
	}, nil
}

func startGatewayNow(ctx context.Context, a *agent.Agent, ch relayChannel, caPEM []byte, databaseEgress *netsec.RelayEgress) (func(), error) {
	addr := strings.TrimSpace(*accessGatewayListen)
	if addr == "" {
		return func() {}, nil
	}
	if !agentCarriesRole(a.Roles(), mtls.AgentRoleGateway) {
		return nil, errors.New("--access-gateway-listen needs the gateway role, which this agent was not granted; " +
			"grant it with trstctl-cli agents roles grant, then restart the agent")
	}
	hosts := gatewayHosts(addr, *accessGatewayHosts)
	if len(hosts) == 0 {
		return nil, errors.New("access gateway: name the host clients reach it by with --access-gateway-hosts")
	}
	cert, err := mtls.NewRenewingServerCertificate(mtls.WithRenewedCAs(caPEM, a.CertificatePEM()), hosts, func(csr []byte) ([]byte, error) {
		signCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		resp, err := ch.c.SignGatewayServerCertificate(signCtx, &transport.SignGatewayServerCertificateRequest{CSRDER: csr, Hosts: hosts})
		if err != nil {
			return nil, err
		}
		block, _ := pem.Decode(resp.CertificatePEM)
		if block == nil {
			return nil, errors.New("gateway serving certificate is not PEM")
		}
		return block.Bytes, nil
	})
	if err != nil {
		return nil, fmt.Errorf("access gateway serving certificate: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	go cert.Run(ctx, func(_ time.Time, err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: access gateway certificate renewal:", err)
		}
	})
	ln, err := mtls.GatewayListen(addr, cert)
	if err != nil {
		cancel()
		cert.Close()
		return nil, fmt.Errorf("access gateway cannot listen on %s: %w", addr, err)
	}
	gw, err := accessgateway.New(accessgateway.Config{Channel: ch, Listener: ln, DatabaseEgress: databaseEgress,
		DesktopHelper: strings.TrimSpace(*accessGatewayDesktopHelper), MaxDesktopConnections: *accessGatewayDesktopLimit,
		Logf: func(format string, args ...any) { fmt.Fprintf(os.Stderr, "trstctl-agent: "+format+"\n", args...) }})
	if err != nil {
		cancel()
		_ = ln.Close()
		cert.Close()
		return nil, fmt.Errorf("access gateway: %w", err)
	}
	gatewayServing.Store(true)
	fmt.Printf("trstctl-agent: access gateway listening on %s for hosts %s\n", ln.Addr(), strings.Join(hosts, ", "))
	go func() {
		err := gw.Run(ctx)
		gatewayServing.Store(false)
		if err != nil {
			fmt.Fprintln(os.Stderr, "trstctl-agent: access gateway stopped:", err)
		}
		cert.Close()
	}()
	return cancel, nil
}

// gatewayHosts is the host names the gateway's certificate names: the flag's
// list, or the listen address's host when it is a specific one.
func gatewayHosts(listen, flagValue string) []string {
	var out []string
	for _, h := range strings.Split(flagValue, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	if len(out) > 0 {
		return out
	}
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" || host == "0.0.0.0" || host == "::" {
		return nil
	}
	return []string{host}
}

func desktopHelperReady() bool {
	path := strings.TrimSpace(*accessGatewayDesktopHelper)
	return path != "" && rdp.CheckHelper(path) == nil
}
