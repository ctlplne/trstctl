// SPDX-License-Identifier: BUSL-1.1

//go:build linux

package netconfine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Supported reports whether this platform can confine a command's network.
const Supported = true

// Isolate makes cmd start in a new user namespace, mapped to the caller's own
// user and group as namespace UID/GID 0, with network, PID, IPC and mount
// namespaces of its own (C0433). UID 0 retains CAP_NET_ADMIN and CAP_SYS_ADMIN
// across the helper's exec so it can bring loopback up and mount its own
// /proc; the helper permanently disables root privilege on exec and drops its
// capabilities before it starts the command. The child is killed if its
// launcher dies, and because the helper is process 1 of its PID namespace,
// everything the command started dies with the helper.
func Isolate(cmd *exec.Cmd) error {
	if !seccompSupported {
		return fmt.Errorf("%w: no system-call filter for this processor architecture", ErrUnsupported)
	}
	uid, gid := os.Getuid(), os.Getgid()
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: syscall.CLONE_NEWUSER | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID |
			syscall.CLONE_NEWIPC | syscall.CLONE_NEWNS,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: gid, Size: 1}},
		Pdeathsig:   syscall.SIGKILL,
	}
	return nil
}

// RunBootstrap starts the namespace helper from a separate process. The
// launcher keeps its process privacy setting while this process creates the
// child user and network namespaces.
func RunBootstrap(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if _, _, err := parseHelperArgs(args); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 125
	}
	self, err := os.Executable()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "netconfine: locate helper image: %v\n", err)
		return 125
	}
	cmd := exec.Command(self, append([]string{HelperArg}, args...)...) // #nosec G204 G702 -- re-executes this exact binary with validated helper arguments inside the new namespaces (CWE-78).
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	if err := Isolate(cmd); err != nil {
		_, _ = fmt.Fprintf(stderr, "netconfine: prepare namespace helper: %v\n", err)
		return 125
	}
	err = cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exitErr):
		return exitErr.ExitCode()
	default:
		_, _ = fmt.Fprintf(stderr, "netconfine: start namespace helper: %v\n", err)
		return 125
	}
}

// RunHelper is the helper inside the new namespaces: it brings loopback up,
// listens on each forward's address and carries its connections out, drops
// its capabilities, then runs the command with the environment it was given
// and returns its exit status (125 when it could not get that far).
func RunHelper(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "netconfine: %v\n", err)
		return 125
	}
	forwards, argv, err := parseHelperArgs(args)
	if err != nil {
		return fail(err)
	}
	if err := loopbackUp(); err != nil {
		return fail(fmt.Errorf("bring loopback up: %w", err))
	}
	// C0433: the command sees only the processes of its own PID namespace.
	// Some container runtimes mask parts of /proc and the kernel then refuses a
	// fresh one; the command still cannot signal or trace a host process, but
	// it can read what /proc shows its user about them, so say so.
	if err := privateProc(); err != nil {
		_, _ = fmt.Fprintf(stderr, "netconfine: warning: this host refused a private /proc (%v); the command can still read the host's /proc entries for its own user\n", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, f := range forwards {
		ln, err := net.Listen("tcp", f.Listen)
		if err != nil {
			return fail(fmt.Errorf("listen on %s: %w", f.Listen, err))
		}
		go forward(ctx, ln, f.Socket)
	}
	// Capability state belongs to an OS thread. Keep this thread through
	// fork/exec so the child inherits the restrictions before any command runs.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Lock the securebits before clearing permitted caps: namespace UID 0 must
	// never regain them on exec. no_new_privs also blocks file capabilities.
	const securebits = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 6) | (1 << 7)
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, securebits, 0, 0, 0); err != nil {
		return fail(fmt.Errorf("lock privilege drop: %w", err))
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fail(fmt.Errorf("disable privilege gain: %w", err))
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return fail(fmt.Errorf("drop capabilities: %w", err))
	}
	caps := [2]unix.CapUserData{}
	if err := unix.Capset(&unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}, &caps[0]); err != nil {
		return fail(fmt.Errorf("clear permitted capabilities: %w", err))
	}
	// C0433: the command cannot open a Unix socket, so the host's pathname
	// sockets (an SSH or GPG agent, a container runtime, the session bus) are
	// out of its reach. The filter is on this thread alone: the forwards above
	// run on other threads and keep dialing their tunnel sockets.
	if err := denyUnixSockets(); err != nil {
		return fail(fmt.Errorf("install the system-call filter: %w", err))
	}
	cmd := exec.Command(argv[0], argv[1:]...) // #nosec G204 G702 -- runs the launcher's own command line verbatim, without a shell, inside the confined network (CWE-78)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	cmd.Env = os.Environ()
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for s := range signals {
			_ = cmd.Process.Signal(s)
		}
	}()
	err = cmd.Wait()
	signal.Stop(signals)
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exitErr):
		return exitErr.ExitCode()
	default:
		return fail(err)
	}
}

// loopbackUp sets the namespace's lo interface up.
func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}

// privateProc gives the helper's mount namespace its own /proc, which lists
// only the processes of the helper's PID namespace. Mount changes are kept
// from propagating to the host first.
func privateProc() error {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return fmt.Errorf("make mounts private: %w", err)
	}
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, ""); err != nil {
		return fmt.Errorf("mount /proc: %w", err)
	}
	return nil
}

// Classic BPF opcodes and seccomp return values the filter uses.
const (
	bpfLoadWord = 0x20 // BPF_LD | BPF_W | BPF_ABS
	bpfJumpEq   = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
	bpfJumpGE   = 0x35 // BPF_JMP | BPF_JGE | BPF_K
	bpfReturn   = 0x06 // BPF_RET | BPF_K

	seccompAllow = 0x7fff0000
	seccompErrno = 0x00050000

	// Offsets in struct seccomp_data; both supported architectures are
	// little-endian, so an argument's low word comes first.
	seccompNR   = 0
	seccompArch = 4
	seccompArg0 = 16

	// x32Bit marks an x32-ABI call number on x86-64.
	x32Bit = 0x40000000
)

// unixSocketFilter is the system-call filter for the confined command. In
// order: a call made under another architecture's ABI is refused, so the
// 32-bit entry points cannot be used to step around the rest; io_uring is
// reported as absent, because it can create sockets without the socket call;
// and socket(AF_UNIX, ...) is refused. Everything else is allowed. socketpair
// stays: a pair is connected to nothing outside the process that made it.
func unixSocketFilter() []unix.SockFilter {
	errno := func(e syscall.Errno) uint32 { return seccompErrno | uint32(e) } // #nosec G115 -- an errno is a small positive number (CWE-190)
	return []unix.SockFilter{
		{Code: bpfLoadWord, K: seccompArch},
		{Code: bpfJumpEq, K: seccompAuditArch, Jt: 1, Jf: 0},
		{Code: bpfReturn, K: errno(syscall.EPERM)},
		{Code: bpfLoadWord, K: seccompNR},
		{Code: bpfJumpGE, K: x32Bit, Jt: 0, Jf: 1},
		{Code: bpfReturn, K: errno(syscall.EPERM)},
		{Code: bpfJumpEq, K: unix.SYS_IO_URING_SETUP, Jt: 0, Jf: 1},
		{Code: bpfReturn, K: errno(syscall.ENOSYS)},
		{Code: bpfJumpEq, K: unix.SYS_SOCKET, Jt: 1, Jf: 0},
		{Code: bpfReturn, K: seccompAllow},
		{Code: bpfLoadWord, K: seccompArg0},
		{Code: bpfJumpEq, K: unix.AF_UNIX, Jt: 0, Jf: 1},
		{Code: bpfReturn, K: errno(syscall.EACCES)},
		{Code: bpfReturn, K: seccompAllow},
	}
}

// denyUnixSockets installs unixSocketFilter on the calling thread. The caller
// has locked the thread and set no_new_privs; the command it then starts
// inherits the filter and can never remove it.
func denyUnixSockets() error {
	if !seccompSupported {
		return ErrUnsupported
	}
	filter := unixSocketFilter()
	prog := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}                                   // #nosec G115 -- the filter is 14 instructions (CWE-190)
	err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&prog)), 0, 0) // #nosec G103 -- prctl takes the filter program by address (CWE-242)
	runtime.KeepAlive(filter)
	return err
}
