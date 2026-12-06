// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package netconfine

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The test binary is also the helper and the confined probe.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == HelperArg {
		os.Exit(RunHelper(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == BootstrapArg {
		os.Exit(RunBootstrap(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}
	if targets := os.Getenv("TRSTCTL_NETCONFINE_PROBE"); targets != "" {
		os.Exit(probe(strings.Split(targets, ",")))
	}
	os.Exit(m.Run())
}

func TestBootstrapConfinesAfterLauncherPrivacy(t *testing.T) {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.Prctl(unix.PR_SET_DUMPABLE, 1, 0, 0, 0); err != nil {
			t.Errorf("restore test-process privacy state: %v", err)
		}
	}()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv := Wrap(self, nil, []string{"/bin/true"})
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the test runs only its own binary through Wrap
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("private launcher did not start its confined helper: %v output=%s", err, out)
	}
}

// probe dials each target and says what happened, then names its effective
// capabilities.
func probe(targets []string) int {
	for _, target := range targets {
		conn, err := net.DialTimeout("tcp", target, 2*time.Second) // #nosec G704 -- the probe dials the test's own listeners to show which the confinement lets through
		if err != nil {
			fmt.Printf("%s: %s\n", target, dialFailure(err))
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = conn.Write([]byte("hello\n"))
		reply, _ := bufio.NewReader(conn).ReadString('\n')
		_ = conn.Close()
		fmt.Printf("%s: reached %q\n", target, strings.TrimSpace(reply))
	}
	// C0433: what the command can do beyond the network.
	if path := os.Getenv("TRSTCTL_NETCONFINE_UNIX"); path != "" {
		conn, err := net.DialTimeout("unix", path, 2*time.Second) // #nosec G704 -- the test names its own socket path in the environment (CWE-918)
		switch {
		case err == nil:
			_ = conn.Close()
			fmt.Println("unix: reached")
		case errors.Is(err, syscall.EACCES):
			fmt.Println("unix: denied")
		default:
			fmt.Println("unix: failed:", err)
		}
	}
	if fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err == nil {
		_ = unix.Close(fds[0])
		_ = unix.Close(fds[1])
		fmt.Println("socketpair: ok")
	} else {
		fmt.Println("socketpair:", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 0, 0, 0); errno == unix.ENOSYS {
		fmt.Println("io_uring: absent")
	} else {
		fmt.Println("io_uring:", errno)
	}
	fmt.Printf("parent pid: %d\n", os.Getppid())
	for _, ns := range []string{"ipc", "pid", "mnt"} {
		link, _ := os.Readlink("/proc/self/ns/" + ns)
		fmt.Printf("ns %s: %s\n", ns, link)
	}
	if entries, err := os.ReadDir("/proc"); err == nil {
		processes := 0
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err == nil {
				processes++
			}
		}
		fmt.Printf("processes in /proc: %d\n", processes)
	}
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			fmt.Println(strings.Join(strings.Fields(line), " "))
		}
	}
	return 0
}

func dialFailure(err error) string {
	switch {
	case errors.Is(err, syscall.ENETUNREACH):
		return "unreachable"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	default:
		return "failed: " + err.Error()
	}
}

// A257-L2 Done-when (Linux): a confined command reaches its forwards and
// nothing else. Outside the confinement an echo server serves a Unix socket and
// another listens on every address; the confined probe reaches the echo
// through its forward's loopback address, gets refused on the other server's
// loopback port (another network's loopback) and finds the host's own address
// unreachable (its network has no route anywhere), and runs with no
// capability.
func TestConfinedCommandReachesOnlyItsForwardsA257L2(t *testing.T) {
	dir, err := os.MkdirTemp("", "nc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "account-1.sock")
	upstream, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upstream.Close() })
	echo := func(ln net.Listener, label string) {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				line, _ := bufio.NewReader(conn).ReadString('\n')
				_, _ = conn.Write([]byte(label + " " + line))
			}()
		}
	}
	go echo(upstream, "tunnel")
	outside, err := net.Listen("tcp", "0.0.0.0:0") // #nosec G102 -- the outside listener answers on every address so the test proves the confined command reaches none of them
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outside.Close() })
	go echo(outside, "outside")
	port := outside.Addr().(*net.TCPAddr).Port
	hostIP := ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
			hostIP = ipnet.IP.String()
			break
		}
	}
	if hostIP == "" {
		t.Skip("no non-loopback IPv4 address to try from inside the confinement")
	}
	// Outside the confinement the host address answers.
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", hostIP, port), 2*time.Second); err != nil {
		t.Fatalf("the outside server is not reachable outside the confinement: %v", err)
	} else {
		_ = conn.Close()
	}
	targets := []string{"127.0.0.1:30001", fmt.Sprintf("127.0.0.1:%d", port), fmt.Sprintf("%s:%d", hostIP, port)}
	argv := Wrap(os.Args[0], []Forward{{Listen: "127.0.0.1:30001", Socket: socket}}, []string{os.Args[0]})
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 -- the test re-runs its own binary through Wrap
	cmd.Env = append(os.Environ(), "TRSTCTL_NETCONFINE_PROBE="+strings.Join(targets, ","), "TRSTCTL_NETCONFINE_UNIX="+socket)
	// Outside the confinement the same Unix socket answers.
	if conn, err := net.DialTimeout("unix", socket, 2*time.Second); err != nil {
		t.Fatalf("the Unix socket is not reachable outside the confinement: %v", err)
	} else {
		_ = conn.Close()
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "operation not permitted") || errors.Is(err, syscall.EPERM) {
			t.Skipf("this host refuses an unprivileged user namespace: %v\n%s", err, out)
		}
		t.Fatalf("the confined probe failed: %v\n%s", err, out)
	}
	got := string(out)
	for _, want := range []string{
		`127.0.0.1:30001: reached "tunnel hello"`,
		fmt.Sprintf("127.0.0.1:%d: refused", port),
		fmt.Sprintf("%s:%d: unreachable", hostIP, port),
		"CapEff: 0000000000000000",
		// C0433: no Unix socket to a pathname on the host, though a socket
		// pair still works, no io_uring, and the helper is the command's
		// parent as process 1 of a PID namespace of its own.
		"unix: denied",
		"socketpair: ok",
		"io_uring: absent",
		"parent pid: 1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("the confined probe said:\n%s\nwant a line %q", got, want)
		}
	}
	for _, ns := range []string{"ipc", "pid", "mnt"} {
		own, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, "ns "+ns+": "+own+"\n") || !strings.Contains(got, "ns "+ns+": "+ns+":[") {
			t.Fatalf("the confined probe shares this process's %s namespace %s:\n%s", ns, own, got)
		}
	}
	// A private /proc lists the helper and the probe. A container runtime that
	// masks parts of /proc makes the kernel refuse one; the helper then says so.
	if !strings.Contains(got, "refused a private /proc") && !strings.Contains(got, "processes in /proc: 2\n") {
		t.Fatalf("the confined probe sees more than its own processes in /proc:\n%s", got)
	}
	t.Logf("A257L2_CONFINED_OK\n%s", got)
}
