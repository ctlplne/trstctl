// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/connector/native/fileaccess"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// runAccessConnect is "trstctl-cli access sessions connect <session-id>" (A254):
// it reads a gateway-delivered session, listens on a loopback address, and
// carries each local connection to the session's gateway over TLS verified
// against the gateway's agent certificate, opening with the session's ticket.
// Stock clients (psql, mysql, mongosh, redis-cli, curl, kubectl, ssh) connect to the local address; neither they nor
// this command ever receive the upstream credential. For an SSH session it
// first learns the gateway's SSH host key through that verified tunnel and
// writes it to a known_hosts file for the ssh command it prints.
func runAccessConnect(ctx context.Context, args []string, env Env, stdout, stderr io.Writer, server, token, tenant, caFile string) int {
	if commandHelpRequested(args) {
		_, _ = fmt.Fprintln(stdout, "usage: trstctl-cli access sessions connect <session-id> --ticket-file FILE [--listen 127.0.0.1:PORT]")
		return 0
	}
	fs := flag.NewFlagSet("access sessions connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ticketFile := fs.String("ticket-file", "", "file holding the session's one-time ticket (from the open)")
	listen := fs.String("listen", "127.0.0.1:0", "loopback address the local client connects to")
	knownHosts := fs.String("known-hosts", "", "SSH sessions: file to write the gateway's host key to (default: the ticket file with .known_hosts appended)")
	allowOthers := fs.Bool("allow-other-local-users", false, "admit tunnel connections from every user on this host, not only the user running this command")
	kubeconfig := fs.String("kubeconfig", "", "Kubernetes sessions: file to write a kubeconfig for the tunnel to (default: the ticket file with .kubeconfig appended)")
	// The session ID may come before or after the flags.
	var sessionID string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sessionID, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if sessionID == "" && fs.NArg() == 1 {
		sessionID = fs.Arg(0)
	} else if fs.NArg() != 0 {
		sessionID = ""
	}
	if sessionID == "" || *ticketFile == "" {
		_, _ = fmt.Fprintln(stderr, "usage: trstctl-cli access sessions connect <session-id> --ticket-file FILE [--listen 127.0.0.1:PORT]")
		return 2
	}
	host, _, err := net.SplitHostPort(*listen)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		_, _ = fmt.Fprintln(stderr, "trstctl: --listen must be a loopback address")
		return 2
	}
	raw, err := os.ReadFile(*ticketFile) // #nosec G304 -- the operator names their own ticket file (CWE-22)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl: read ticket:", err)
		return 1
	}
	ticket := strings.TrimSpace(string(raw))
	secret.Wipe(raw)
	var localArtifacts []string
	defer func() {
		for _, path := range localArtifacts {
			_ = os.Remove(path)
		}
	}()
	httpClient, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl:", err)
		return 1
	}
	delivery, targetType, err := readGatewayDelivery(ctx, httpClient, server, token, tenant, sessionID)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl:", err)
		return 1
	}
	delivery.localCapability = crypto.LocalTunnelCapability([]byte(ticket))
	delivery.localArtifactDir = filepath.Dir(*ticketFile)
	delivery.localArtifacts = &localArtifacts
	var hostKey string
	if targetType == "ssh" || targetType == "netdevice" {
		if hostKey, err = probeGatewayHostKey(ctx, delivery, sessionID, ticket); err != nil {
			_, _ = fmt.Fprintln(stderr, "trstctl:", err)
			return 1
		}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl: listen:", err)
		return 1
	}
	defer func() { _ = ln.Close() }()
	_, _ = fmt.Fprintf(stdout, "session %s: connect your client to %s (gateway %s)\n", sessionID, ln.Addr(), delivery.Address)
	knownHostsPath, kubeconfigPath := *knownHosts, *kubeconfig
	if knownHostsPath == "" {
		knownHostsPath = *ticketFile + ".known_hosts"
	}
	if kubeconfigPath == "" {
		kubeconfigPath = *ticketFile + ".kubeconfig"
	}
	line, err := gatewayClientLine(targetType, ln.Addr().(*net.TCPAddr), hostKey, knownHostsPath, kubeconfigPath, delivery)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "trstctl:", err)
		return 1
	}
	if line != "" {
		_, _ = fmt.Fprintln(stdout, line)
	}
	stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopAccept()
	var wg sync.WaitGroup
	for {
		local, err := ln.Accept()
		if err != nil {
			wg.Wait()
			if ctx.Err() != nil {
				return 0
			}
			_, _ = fmt.Fprintln(stderr, "trstctl: accept:", err)
			return 1
		}
		if !admitLocalTunnelPeer(local, *allowOthers, stderr) {
			_ = local.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := tunnelToGateway(ctx, local, delivery, sessionID, ticket); err != nil {
				_, _ = fmt.Fprintln(stderr, "trstctl:", err)
			}
		}()
	}
}

// gatewayClientLine is the stock client command that reaches a session's
// tunnel at local without the upstream credential: the gateway signs in as
// the session's account. An SSH session's gateway host key is written to
// knownHosts; a Kubernetes session gets a private kubeconfig at kubeconfig
// with only the local capability in its server path.
var awsGatewayCLIRegion = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-[0-9]+$`)

func gatewayClientLine(targetType string, local *net.TCPAddr, hostKey, knownHosts, kubeconfig string, scopes ...gatewayDelivery) (string, error) {
	if targetType == "kubernetes" || targetType == "aws" || targetType == "aws-console" || targetType == "webconsole" || targetType == "gcp" || targetType == "azure" || targetType == "snowflake" || targetType == "clickhouse" {
		if len(scopes) != 1 || len(scopes[0].localCapability) != 64 {
			return "", errors.New("local HTTP tunnel capability is unavailable; reconnect the session")
		}
	}
	switch targetType {
	case "ssh", "netdevice":
		// A270: a network device session is SSH to the gateway, which signs
		// in to the device with the vaulted account.
		entry := fmt.Sprintf("[%s]:%d %s\n", local.IP, local.Port, hostKey)
		if err := os.WriteFile(knownHosts, []byte(entry), 0o600); err != nil {
			return "", fmt.Errorf("write known_hosts: %w", err)
		}
		return fmt.Sprintf("ssh -p %d -o UserKnownHostsFile=%s -o StrictHostKeyChecking=yes %s", local.Port, fileaccess.ShellWord(knownHosts), local.IP), nil
	case "postgres":
		// The gateway signs in as the session's login; the client's user
		// name is ignored and it sends no password.
		return fmt.Sprintf("psql \"host=%s port=%d sslmode=disable\"", local.IP, local.Port), nil
	case "mysql":
		// The gateway answers the client's handshake and signs in as the
		// session's account; the client sends no password.
		return fmt.Sprintf("mysql -h %s -P %d", local.IP, local.Port), nil
	case "mongodb":
		// The gateway signs in as the session's user; the client sends no
		// credential (its own sign-in is refused).
		return fmt.Sprintf("mongosh mongodb://%s:%d/?directConnection=true", local.IP, local.Port), nil
	case "kubernetes":
		config := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: trstctl-gateway\n  cluster:\n    server: http://%s:%d/.trstctl/%s\n"+
			"users:\n- name: trstctl-session\n  user: {}\ncontexts:\n- name: trstctl-session\n  context:\n    cluster: trstctl-gateway\n    user: trstctl-session\n"+
			"current-context: trstctl-session\n", local.IP, local.Port, scopes[0].localCapability)
		if err := writePrivateGatewayFile(kubeconfig, []byte(config)); err != nil {
			return "", fmt.Errorf("write kubeconfig: %w", err)
		}
		if scopes[0].localArtifacts != nil {
			*scopes[0].localArtifacts = append(*scopes[0].localArtifacts, kubeconfig)
		}
		return fmt.Sprintf("kubectl --kubeconfig %s get pods", fileaccess.ShellWord(kubeconfig)), nil
	case "aws":
		if len(scopes) != 1 || (scopes[0].AWSService != "s3" && scopes[0].AWSService != "sts") || !awsGatewayCLIRegion.MatchString(scopes[0].AWSRegion) {
			return "", errors.New("AWS session signing scope is unavailable; retry reading the reviewed session")
		}
		commandGroup := scopes[0].AWSService
		if commandGroup == "s3" {
			commandGroup = "s3api"
		}
		capability := scopes[0].localCapability
		credentials := "[trstctl-tunnel]\naws_access_key_id = TRSTCTLLOCAL\naws_secret_access_key = " + capability + "\naws_session_token = " + capability + "\n"
		path, err := writeTunnelClientFile(scopes[0], "aws", []byte(credentials))
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("env -u AWS_ACCESS_KEY_ID -u AWS_SECRET_ACCESS_KEY -u AWS_SESSION_TOKEN AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=%s aws --profile trstctl-tunnel --endpoint-url http://%s:%d --region %s %s <operation>", shellQuote(path), local.IP, local.Port, scopes[0].AWSRegion, commandGroup), nil
	case "rdp":
		host := local.IP.String()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return fmt.Sprintf("vncviewer -SecurityTypes=None -SendClipboard=0 -AcceptClipboard=0 -RemoteResize=0 %s::%d", host, local.Port), nil
	case "aws-console":
		return fmt.Sprintf("Open http://%s/?trstctl_tunnel=%s in your browser", browserTunnelAddress(local, scopes[0].localCapability), scopes[0].localCapability), nil
	case "webconsole":
		// A273: the gateway signs in to the console; the browser holds only
		// this tunnel's local cookie, not the console's session cookies.
		return fmt.Sprintf("Open http://%s/?trstctl_tunnel=%s in your browser (the gateway signs in to the console for you)", browserTunnelAddress(local, scopes[0].localCapability), scopes[0].localCapability), nil
	case "gcp", "azure":
		path, err := writeTunnelClientFile(scopes[0], "http", []byte("X-Trstctl-Tunnel-Token: "+scopes[0].localCapability+"\n"))
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("curl --fail-with-body --header @%s http://%s:%d/<API-path>", shellQuote(path), local.IP, local.Port), nil
	case "snowflake":
		path, err := writeTunnelClientFile(scopes[0], "http", []byte("X-Trstctl-Tunnel-Token: "+scopes[0].localCapability+"\n"))
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("curl --header @%s http://%s:%d/api/v2/statements -H 'Content-Type: application/json' --data-binary '{\"statement\":\"SELECT 1\"}'", shellQuote(path), local.IP, local.Port), nil
	case "clickhouse":
		// ClickHouse's HTTP interface: the gateway signs each request in as
		// the session's user; the client sends no credential.
		path, err := writeTunnelClientFile(scopes[0], "http", []byte("X-Trstctl-Tunnel-Token: "+scopes[0].localCapability+"\n"))
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("curl --header @%s http://%s:%d/ --data-binary 'SELECT 1'", shellQuote(path), local.IP, local.Port), nil
	case "redis":
		// The gateway signs in as the session's user; the client sends no
		// AUTH (one it sends is refused).
		return fmt.Sprintf("redis-cli -h %s -p %d", local.IP, local.Port), nil
	}
	return "", nil
}

func writeTunnelClientFile(scope gatewayDelivery, kind string, content []byte) (string, error) {
	if scope.localArtifactDir == "" {
		return "", errors.New("local HTTP tunnel artifact directory is unavailable")
	}
	f, err := os.CreateTemp(scope.localArtifactDir, "trstctl-"+kind+"-*")
	if err != nil {
		return "", fmt.Errorf("create private HTTP tunnel client file: %w", err)
	}
	path := f.Name()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return "", fmt.Errorf("write private HTTP tunnel client file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("close private HTTP tunnel client file: %w", err)
	}
	if scope.localArtifacts != nil {
		*scope.localArtifacts = append(*scope.localArtifacts, path)
	}
	return path, nil
}

// Replace the named kubeconfig atomically with a newly private file. os.WriteFile
// would keep an old file's public mode and follow a symlink while writing the
// local capability.
func writePrivateGatewayFile(path string, content []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type gatewayDelivery struct {
	AWSService       string `json:"aws_service"`
	AWSRegion        string `json:"aws_region"`
	Address          string `json:"address"`
	SPIFFEID         string `json:"spiffe_id"`
	CAPEM            string `json:"ca_pem"`
	localCapability  string
	localArtifactDir string
	localArtifacts   *[]string
}

func readGatewayDelivery(ctx context.Context, client *http.Client, server, token, tenant, sessionID string) (gatewayDelivery, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(server, "/")+"/api/v1/access/sessions/"+sessionID, nil)
	if err != nil {
		return gatewayDelivery{}, "", err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if tenant != "" {
		req.Header.Set("X-Tenant-ID", tenant)
	}
	resp, err := client.Do(req)
	if err != nil {
		return gatewayDelivery{}, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return gatewayDelivery{}, "", fmt.Errorf("read session: status %d", resp.StatusCode)
	}
	var session struct {
		Status     string          `json:"status"`
		TargetType string          `json:"target_type"`
		Delivery   string          `json:"delivery"`
		Gateway    gatewayDelivery `json:"gateway"`
	}
	if err := json.Unmarshal(body, &session); err != nil {
		return gatewayDelivery{}, "", err
	}
	switch {
	case session.Delivery != "gateway":
		return gatewayDelivery{}, "", errors.New("this session is not delivered through a gateway")
	case session.Status != "active":
		return gatewayDelivery{}, "", fmt.Errorf("this session is %s", session.Status)
	case session.Gateway.Address == "" || session.Gateway.SPIFFEID == "" || session.Gateway.CAPEM == "":
		return gatewayDelivery{}, "", errors.New("the session's gateway address or identity is not known")
	}
	return session.Gateway, session.TargetType, nil
}

// probeGatewayHostKey opens one verified connection to learn the SSH host key
// the gateway serves the session with; the gateway's answer arrives over the
// TLS connection verified against its agent certificate.
func probeGatewayHostKey(ctx context.Context, delivery gatewayDelivery, sessionID, ticket string) (string, error) {
	remote, err := mtls.GatewayDial(ctx, delivery.Address, []byte(delivery.CAPEM), delivery.SPIFFEID)
	if err != nil {
		return "", fmt.Errorf("gateway: %w", err)
	}
	defer func() { _ = remote.Close() }()
	// DialContext stops tracking the connection once TLS is established.
	// A stalled host-key reply must not keep the CLI running after cancellation.
	stopProbe := context.AfterFunc(ctx, func() { _ = remote.Close() })
	defer stopProbe()
	if _, err := fmt.Fprintf(remote, "TRSTCTL-GATEWAY/1 %s %s\n", sessionID, ticket); err != nil {
		return "", err
	}
	answer, err := readGatewayAnswer(remote)
	if err != nil {
		return "", err
	}
	key, ok := strings.CutPrefix(answer, "OK ")
	if !ok {
		return "", fmt.Errorf("gateway refused the connection: %s", strings.TrimPrefix(answer, "DENY "))
	}
	if fields := strings.Fields(key); len(fields) != 2 || strings.ContainsAny(key, "\r\n") {
		return "", errors.New("gateway answered with no SSH host key")
	}
	return key, nil
}

// tunnelToGateway opens one verified TLS connection to the gateway, presents
// the ticket, and pipes the local connection through once the gateway admits it.
func tunnelToGateway(ctx context.Context, local net.Conn, delivery gatewayDelivery, sessionID, ticket string) error {
	defer func() { _ = local.Close() }()
	remote, err := mtls.GatewayDial(ctx, delivery.Address, []byte(delivery.CAPEM), delivery.SPIFFEID)
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	defer func() { _ = remote.Close() }()
	// Closing the listener stops new connections only. Interrupt this tunnel's
	// pending ticket exchange or idle copies without closing any other session.
	stopTunnel := context.AfterFunc(ctx, func() {
		_ = local.Close()
		_ = remote.Close()
	})
	defer stopTunnel()
	if _, err := fmt.Fprintf(remote, "TRSTCTL-GATEWAY/1 %s %s\n", sessionID, ticket); err != nil {
		return err
	}
	answer, err := readGatewayAnswer(remote)
	if err != nil {
		return err
	}
	if answer != "OK" && !strings.HasPrefix(answer, "OK ") {
		return fmt.Errorf("gateway refused the connection: %s", strings.TrimPrefix(answer, "DENY "))
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, local); done <- struct{}{} }()
	go func() { _, _ = io.Copy(local, remote); done <- struct{}{} }()
	<-done
	return nil
}

// readGatewayAnswer reads the gateway's one-line answer without buffering past it.
func readGatewayAnswer(conn net.Conn) (string, error) {
	r := bufio.NewReaderSize(&oneByteReader{conn}, 16)
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("gateway answer: %w", err)
	}
	return strings.TrimSpace(line), nil
}

// oneByteReader hands bufio one byte per read, so nothing after the answer
// line is consumed from the connection.
type oneByteReader struct{ c net.Conn }

func (o *oneByteReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return o.c.Read(p[:1])
}

// browserTunnelAddress is the session's own .localhost name on the local
// port (C0237). Browsers resolve every .localhost name to loopback, and a
// cookie set there reaches no other loopback host.
func browserTunnelAddress(local *net.TCPAddr, capability string) string {
	return net.JoinHostPort(crypto.LocalTunnelBrowserHost(capability), fmt.Sprint(local.Port))
}
