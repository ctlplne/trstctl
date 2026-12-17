// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	internalcrypto "trstctl.com/trstctl/internal/crypto"
	dodproof "trstctl.com/trstctl/tools/dodcensus/proof"
)

var runtimeRunnerIdentityClosure = []string{
	"go.mod",
	"go.sum",
	"tools/dodcensus/Dockerfile.runtime-runner",
	"tools/dodcensus/runtime-runner-base.txt",
}

const runtimeRunnerBaseFile = "tools/dodcensus/runtime-runner-base.txt"

const (
	runtimeRunnerAuditCapabilities  = "checkpoint_restore,+setgid,+setpcap,+sys_ptrace,+dac_read_search"
	runtimeRunnerAuditCapabilityHex = "0000010000080144"
)

// runtimeRunnerPlatforms are the platforms a shipped profile's runner may be
// built for: linux/amd64 for the shipped proof profiles and linux/arm64 for the
// arm64 proof profile (A127), each run natively on a host of that architecture.
var runtimeRunnerPlatforms = map[string]bool{"linux/amd64": true, "linux/arm64": true}

func validateRuntimeRunnerProof(where string, profile BuildProfile) error {
	proof := profile.RuntimeRunner
	if proof.Dockerfile == "" || proof.Platform == "" || proof.Identity == "" {
		return fmt.Errorf("%s has no complete cross-host runtime runner", where)
	}
	if proof.Dockerfile != "tools/dodcensus/Dockerfile.runtime-runner" {
		return fmt.Errorf("%s runtime runner uses unreviewed Dockerfile %q", where, proof.Dockerfile)
	}
	if proof.Platform != profile.GOOS+"/"+profile.GOARCH || !runtimeRunnerPlatforms[proof.Platform] {
		return fmt.Errorf("%s runtime runner platform %q does not exactly match a supported linux/amd64 or linux/arm64 profile", where, proof.Platform)
	}
	if !pinnedImagePattern.MatchString(proof.Identity) {
		return fmt.Errorf("%s runtime runner identity %q is not digest pinned", where, proof.Identity)
	}
	want := append([]string(nil), runtimeRunnerIdentityClosure...)
	got := append([]string(nil), proof.IdentityFiles...)
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(want, "\n") != strings.Join(got, "\n") {
		return fmt.Errorf("%s runtime runner identity_files = %v, want exact %v", where, got, want)
	}
	return nil
}

func inspectRuntimeRunnerProof(repo string, profile BuildProfile) checkEvidence {
	proof := profile.RuntimeRunner
	required := []string{
		"runtime_runner=" + proof.Identity,
		"runtime_runner_platform=" + proof.Platform,
		"runtime_runner_dockerfile=" + proof.Dockerfile,
	}
	required = append(required, proof.IdentityFiles...)
	evidence := checkEvidence{Required: required}
	if err := validateRuntimeRunnerProof("shipped build profile", profile); err != nil {
		evidence.Detail = err.Error()
		return evidence
	}
	digest, err := commandIdentityDigest(repo, proof.IdentityFiles)
	if err != nil {
		evidence.Detail = "runtime runner identity closure: " + err.Error()
		return evidence
	}
	if !strings.HasSuffix(proof.Identity, "@"+digest) {
		evidence.Detail = fmt.Sprintf("runtime runner identity does not bind closure digest %s", digest)
		return evidence
	}
	baseReference, err := runtimeRunnerBaseReference(repo)
	if err != nil {
		evidence.Detail = "runtime runner base pin: " + err.Error()
		return evidence
	}
	evidence.Required = append(evidence.Required, "runtime_runner_base="+baseReference)
	path, err := safeRepoPath(repo, proof.Dockerfile)
	if err != nil {
		evidence.Detail = err.Error()
		return evidence
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
	if err != nil {
		evidence.Detail = "read runtime runner Dockerfile: " + err.Error()
		return evidence
	}
	source := string(raw)
	instructions := dockerInstructions(source)
	if err := requireNoDefaultDockerArg(source, "BASE_IMAGE"); err != nil {
		evidence.Detail = "runtime runner base: " + err.Error()
		return evidence
	}
	if err := requirePinnedAptSnapshot(source); err != nil {
		evidence.Detail = "runtime runner packages: " + err.Error()
		return evidence
	}
	for _, fragment := range []string{
		"ca-certificates docker.io git openssl python3",
		"KIND_VERSION=v0.31.0",
		"KIND_LINUX_AMD64_SHA256=eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa",
		"KIND_LINUX_ARM64_SHA256=8e1014e87c34901cc422a1445866835d1e666f2a61301c27e722bdeab5a1f7e4",
		"OPENSSL_VERSION=3.5.7",
		"OPENSSL_SOURCE_SHA256=a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8",
		"/usr/local/bin/openssl list -signature-algorithms",
		"OPENSSL_CONF=/dev/null",
		"COPY go.mod go.sum /runtime-modules/",
		"GOFLAGS=-mod=readonly go mod download all",
		"chown -R 0:0 /go",
		"chmod -R a-w /go",
		`ENTRYPOINT ["/usr/local/go/bin/go"]`,
	} {
		if !dockerInstructionsContain(instructions, fragment) {
			evidence.Detail = fmt.Sprintf("runtime runner omits required native proof input %q", fragment)
			return evidence
		}
	}
	for _, forbidden := range []string{
		"chown -R 65532:65532 /go",
		`ENTRYPOINT ["go"]`,
	} {
		if dockerInstructionsContain(instructions, forbidden) {
			evidence.Detail = fmt.Sprintf("runtime runner retains mutable/ambient toolchain input %q", forbidden)
			return evidence
		}
	}
	evidence.OK = true
	evidence.Found = append([]string(nil), evidence.Required...)
	evidence.Detail = "runtime runner base, package snapshot, module bytes, platform, and identity closure are pinned"
	return evidence
}

func dockerInstructionsContain(instructions []string, fragment string) bool {
	for _, instruction := range instructions {
		start := strings.Index(instruction, fragment)
		if start < 0 {
			continue
		}
		comment := strings.Index(instruction, " #")
		if comment < 0 || comment >= start {
			return true
		}
	}
	return false
}

type linuxRuntimeExecutor struct {
	mu     sync.Mutex
	images map[string]runtimeRunnerImage
}

type runtimeRunnerImage struct {
	tag string
	id  string
}

const runtimeRunnerPreflightScript = `import hashlib
import os
import pathlib
import select
import socket
import stat
import subprocess
import time
import urllib.request

if os.geteuid() == 0:
    raise RuntimeError("runtime runner unexpectedly has root privileges")

expected_uid = int(os.environ["TRSTCTL_DOD_PREFLIGHT_UID"])
expected_gid = int(os.environ["TRSTCTL_DOD_PREFLIGHT_GID"])
expected_socket_uid = int(os.environ["TRSTCTL_DOD_PREFLIGHT_SOCKET_UID"])
expected_socket_gid = int(os.environ["TRSTCTL_DOD_PREFLIGHT_SOCKET_GID"])
if os.geteuid() != expected_uid or os.getegid() != expected_gid:
    raise RuntimeError("runtime runner identity is %d:%d, want %d:%d" % (
        os.geteuid(), os.getegid(), expected_uid, expected_gid,
    ))
if os.getgroups() != [expected_socket_gid]:
    raise RuntimeError("runtime runner supplementary groups are %r, want only Docker socket gid %d" % (
        os.getgroups(), expected_socket_gid,
    ))
if expected_socket_uid == expected_uid or expected_socket_gid == expected_gid:
    raise RuntimeError("Docker socket owner/group overlaps the shipped process primary identity")

process_status = {}
for line in pathlib.Path("/proc/self/status").read_text().splitlines():
    key, separator, value = line.partition(":")
    if separator:
        fields = value.strip().split()
        process_status[key] = fields[0] if fields else ""
expected_capability = "` + runtimeRunnerAuditCapabilityHex + `"
for field in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
    if process_status.get(field) != expected_capability:
        raise RuntimeError("runtime runner %s is %r, want only the five reviewed audit capabilities (%s)" % (
            field, process_status.get(field), expected_capability,
        ))
if process_status.get("NoNewPrivs") != "1":
    raise RuntimeError("runtime runner did not preserve no-new-privileges")
if process_status.get("Seccomp") != "2":
    raise RuntimeError("runtime runner is not confined by a seccomp filter")

# Capability masks alone do not prove that this kernel assigns map_files to
# CAP_CHECKPOINT_RESTORE. Exercise the exact operation used by the launched
# binary proof and reject old kernels rather than broadening to SYS_ADMIN.
map_probe = subprocess.Popen(["/usr/bin/sleep", "10"])
try:
    map_deadline = time.monotonic() + 2
    while True:
        # Native Linux marks the text mapping r-xp. Under amd64 emulation on
        # arm64, binfmt/QEMU can map the same ELF as r--p. The offset-zero
        # mapping still names the exact sleep image and opens through the
        # kernel-owned map_files link; check its ELF magic below. Requiring
        # r-xp here would reject a valid isolated runner before any proof runs.
        map_rows = [
            row for line in pathlib.Path("/proc/%d/maps" % map_probe.pid).read_text().splitlines()
            if (row := line.split()) and len(row) >= 6 and row[2] == "00000000"
            and row[-1] == "/usr/bin/sleep"
        ]
        if len(map_rows) == 1:
            break
        if map_probe.poll() is not None:
            raise RuntimeError("map_files preflight child exited before its executable map appeared")
        if time.monotonic() >= map_deadline:
            raise RuntimeError("map_files preflight found %d offset-zero sleep mappings" % len(map_rows))
        time.sleep(0.01)
    map_file = pathlib.Path("/proc/%d/map_files/%s" % (map_probe.pid, map_rows[0][0]))
    descriptor = os.open(map_file, os.O_RDONLY)
    try:
        if os.read(descriptor, 4) != b"\x7fELF":
            raise RuntimeError("map_files preflight did not open the mapped ELF object")
    finally:
        os.close(descriptor)
finally:
    map_probe.terminate()
    map_probe.wait(timeout=5)

# The managed-key authorization helper marks its secret-bearing process
# non-dumpable. Prove the audit can still inspect a live same-UID descriptor
# table; the launched product loses SYS_PTRACE before its own exec.
ptrace_probe = subprocess.Popen(
    ["/usr/bin/python3", "-c", "import ctypes,time; assert ctypes.CDLL(None).prctl(4,0,0,0,0)==0; print('ready', flush=True); time.sleep(10)"],
    stdout=subprocess.PIPE,
)
try:
    readable, _, _ = select.select([ptrace_probe.stdout], [], [], 2)
    if not readable or ptrace_probe.stdout.readline() != b"ready\n":
        raise RuntimeError("non-dumpable descriptor probe did not start")
    if not os.listdir("/proc/%d/fd" % ptrace_probe.pid):
        raise RuntimeError("non-dumpable descriptor probe has no readable descriptors")
finally:
    ptrace_probe.terminate()
    ptrace_probe.wait(timeout=5)

version = subprocess.run(
    ["/usr/local/go/bin/go", "version"],
    check=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    env={"PATH": "/usr/local/go/bin:/usr/bin:/bin"},
).stdout.strip()
expected_platform = os.environ["TRSTCTL_DOD_PREFLIGHT_PLATFORM"]
kind_digests = {
    "linux/amd64": "eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa",
    "linux/arm64": "8e1014e87c34901cc422a1445866835d1e666f2a61301c27e722bdeab5a1f7e4",
}
if expected_platform not in kind_digests:
    raise RuntimeError("runtime runner platform %r is not a reviewed profile platform" % expected_platform)
if version != "go version go1.26.12 " + expected_platform:
    raise RuntimeError("runtime runner toolchain identity is %r" % version)

kind_path = pathlib.Path("/usr/local/bin/kind")
kind_digest = hashlib.sha256(kind_path.read_bytes()).hexdigest()
if kind_digest != kind_digests[expected_platform]:
    raise RuntimeError("runtime runner kind v0.31.0 digest is %r" % kind_digest)
kind_version = subprocess.run(
    [str(kind_path), "version"], check=True, stdout=subprocess.PIPE,
    stderr=subprocess.PIPE, text=True,
).stdout.strip()
if "kind v0.31.0" not in kind_version:
    raise RuntimeError("runtime runner kind identity is %r" % kind_version)

openssl_version = subprocess.run(
    ["/usr/local/bin/openssl", "version"], check=True, stdout=subprocess.PIPE,
    stderr=subprocess.PIPE, text=True,
).stdout.strip()
if not openssl_version.startswith("OpenSSL 3.5.7 "):
    raise RuntimeError("runtime runner OpenSSL identity is %r" % openssl_version)
if os.environ.get("OPENSSL_CONF") != "/dev/null":
    raise RuntimeError("runtime runner OpenSSL uses ambient configuration")
openssl_signatures = subprocess.run(
    ["/usr/local/bin/openssl", "list", "-signature-algorithms"], check=True,
    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
).stdout
if b"ML-DSA-65" not in openssl_signatures:
    raise RuntimeError("runtime runner OpenSSL omits ML-DSA-65")

module_root = pathlib.Path("/go/pkg/mod")
for parent in (pathlib.Path("/go"), pathlib.Path("/go/pkg"), module_root):
    metadata = os.lstat(parent)
    if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o222:
        raise RuntimeError("baked module-cache parent is not root-owned and non-writable: %s" % parent)

checked = 0
write_probe = None
def fail_walk(error):
    raise error

for current, directories, files in os.walk(module_root, topdown=True, onerror=fail_walk, followlinks=False):
    for name in [""] + directories + files:
        path = pathlib.Path(current) if name == "" else pathlib.Path(current) / name
        metadata = os.lstat(path)
        if stat.S_ISLNK(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o222:
            raise RuntimeError("baked module-cache entry is mutable, foreign-owned, or a symlink: %s" % path)
        checked += 1
        if checked > 250000:
            raise RuntimeError("baked module cache exceeds the reviewed entry bound")
        if write_probe is None and stat.S_ISREG(metadata.st_mode) and path.suffix == ".go":
            write_probe = path
if checked < 2 or write_probe is None:
    raise RuntimeError("baked module cache is empty or has no Go source")
try:
    descriptor = os.open(write_probe, os.O_WRONLY)
except PermissionError:
    pass
else:
    os.close(descriptor)
    raise RuntimeError("runtime UID can mutate baked module source: %s" % write_probe)

for variable in ("TRSTCTL_DOD_PREFLIGHT_CACHE", "TRSTCTL_DOD_PREFLIGHT_RECEIPTS"):
    directory = pathlib.Path(os.environ[variable])
    probe = directory / ".trstctl-dod-runner-preflight"
    descriptor = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, b"trstctl-dod-runner-preflight")
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
        probe.unlink()

receipt_directory = pathlib.Path(os.environ["TRSTCTL_DOD_PREFLIGHT_RECEIPTS"])
short_directory = pathlib.Path(os.environ["TRSTCTL_DOD_PREFLIGHT_SHORT_TMP"])
if not os.path.samefile(receipt_directory, short_directory):
    raise RuntimeError("short runtime path is not the private receipt mount")
short_probe = short_directory / ".trstctl-dod-short-path-preflight"
descriptor = os.open(short_probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.write(descriptor, b"short-runtime-path")
    os.fsync(descriptor)
finally:
    os.close(descriptor)
if (receipt_directory / short_probe.name).read_bytes() != b"short-runtime-path":
    raise RuntimeError("short runtime path does not share receipt bytes")
short_probe.unlink()

system_tmp = pathlib.Path("/tmp")
metadata = os.stat(system_tmp)
capacity = os.statvfs(system_tmp).f_blocks * os.statvfs(system_tmp).f_frsize
if not stat.S_ISDIR(metadata.st_mode) or stat.S_IMODE(metadata.st_mode) != 0o1777 or capacity != 2 * 1024 * 1024 * 1024:
    raise RuntimeError("/tmp is not the bounded private 01777 tmpfs")
tmp_probe = system_tmp / ".trstctl-dod-tmpfs-preflight"
descriptor = os.open(tmp_probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.close(descriptor)
tmp_probe.unlink()

exec_root = pathlib.Path(os.environ["TRSTCTL_DOD_RUNTIME_EXEC_ROOT"])
exec_metadata = os.lstat(exec_root)
exec_capacity = os.statvfs(exec_root).f_blocks * os.statvfs(exec_root).f_frsize
if (not stat.S_ISDIR(exec_metadata.st_mode) or stat.S_ISLNK(exec_metadata.st_mode) or
        stat.S_IMODE(exec_metadata.st_mode) != 0o700 or
        exec_metadata.st_uid != expected_uid or exec_metadata.st_gid != expected_gid or
        exec_capacity != 1024 * 1024 * 1024):
    raise RuntimeError("runtime executable root is not the bounded private 0700 tmpfs")
exec_probe = exec_root / ".trstctl-dod-exec-preflight"
exec_probe.write_bytes(pathlib.Path("/usr/bin/true").read_bytes())
exec_probe.chmod(0o500)
try:
    subprocess.run([str(exec_probe)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
finally:
    exec_probe.unlink()

socket_metadata = os.stat("/var/run/docker.sock")
if (not stat.S_ISSOCK(socket_metadata.st_mode) or
        socket_metadata.st_uid != expected_socket_uid or
        socket_metadata.st_gid != expected_socket_gid or
        socket_metadata.st_mode & 0o020 == 0 or socket_metadata.st_mode & 0o002 != 0):
    raise RuntimeError("mounted Docker socket identity/mode changed after host inspection")
daemon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
daemon.settimeout(5)
try:
    import http.client
    daemon.connect("/var/run/docker.sock")
    daemon.sendall(b"GET /_ping HTTP/1.0\r\n\r\n")
    # Stream reads can split the status, headers and two-byte body.
    # Check the actual status and keep even an unframed body bounded.
    with http.client.HTTPResponse(daemon) as response:
        response.begin()
        if (response.status != 200 or response.reason != "OK" or
                response.getheader("Content-Length") not in (None, "2") or
                response.read(3) != b"OK"):
            raise RuntimeError("mounted Docker daemon did not answer _ping")
finally:
    daemon.close()

request = urllib.request.Request(os.environ["TRSTCTL_DOD_PREFLIGHT_BROKER"])
request.add_header("Authorization", "Bearer " + os.environ["TRSTCTL_DOD_PREFLIGHT_TOKEN"])
with urllib.request.urlopen(request, timeout=5) as response:
    if response.status != 204:
        raise RuntimeError("parent broker health status was %d" % response.status)
`

var reviewedHostDockerCommands = map[string]bool{
	"build":   true,
	"context": true,
	"image":   true,
	"network": true,
	"run":     true,
}

func newLinuxRuntimeExecutor() *linuxRuntimeExecutor {
	return &linuxRuntimeExecutor{images: map[string]runtimeRunnerImage{}}
}

func (r *linuxRuntimeExecutor) prepare(ctx context.Context, repo string, profile BuildProfile) (string, error) {
	if evidence := inspectRuntimeRunnerProof(repo, profile); !evidence.OK {
		return "", fmt.Errorf("runtime runner proof: %s", evidence.Detail)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := profile.RuntimeRunner.Identity + "/" + profile.RuntimeRunner.Platform
	if image, ok := r.images[key]; ok {
		return image.id, nil
	}
	baseReference, err := runtimeRunnerBaseReference(repo)
	if err != nil {
		return "", err
	}
	identityDigest := strings.TrimPrefix(profile.RuntimeRunner.Identity[strings.LastIndex(profile.RuntimeRunner.Identity, "@")+1:], "sha256:")
	// Concurrent invocations can build different image indexes from the
	// same pinned inputs. Keep a private reference alive until the last
	// group finishes. Execution and receipts still use only the image ID.
	nonce, err := internalcrypto.RandomBytes(12)
	if err != nil {
		return "", fmt.Errorf("create runtime runner tag: %w", err)
	}
	tag := fmt.Sprintf("trstctl-dod-runtime-runner:%s-%x", identityDigest[:16], nonce)
	built := runHostCommand(ctx, repo, "docker", "build", "--platform", profile.RuntimeRunner.Platform,
		"-f", profile.RuntimeRunner.Dockerfile, "--build-arg", "BASE_IMAGE="+baseReference, "-t", tag, ".")
	if built.Err != nil {
		return "", fmt.Errorf("build pinned runtime runner: %w: %s", built.Err, strings.TrimSpace(built.Stderr+built.Stdout))
	}
	inspected := runHostCommand(ctx, repo, "docker", "image", "inspect", "--format={{.Id}} {{.Os}}/{{.Architecture}}", tag)
	if inspected.Err != nil {
		return "", fmt.Errorf("inspect pinned runtime runner: %w: %s", inspected.Err, strings.TrimSpace(inspected.Stderr+inspected.Stdout))
	}
	fields := strings.Fields(inspected.Stdout)
	if len(fields) != 2 || fields[1] != profile.RuntimeRunner.Platform {
		return "", fmt.Errorf("runtime runner inspect = %q, want image-id %s", strings.TrimSpace(inspected.Stdout), profile.RuntimeRunner.Platform)
	}
	image, err := parseContentImageID(fields[0])
	if err != nil {
		return "", fmt.Errorf("runtime runner image: %w", err)
	}
	r.images[key] = runtimeRunnerImage{tag: tag, id: image}
	return image, nil
}

// release removes only this invocation's tags. Never force removal of
// an image ID, which may also back a different run or a local build.
func (r *linuxRuntimeExecutor) release(repo string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var errs []error
	for key, image := range r.images {
		current := runHostCommand(ctx, repo, "docker", "image", "inspect", "--format={{.Id}}", image.tag)
		if current.Err != nil || strings.TrimSpace(current.Stdout) != image.id {
			errs = append(errs, fmt.Errorf("cannot verify ownership of runtime runner tag %s (%s)", image.tag, image.id))
			continue
		}
		removed := runHostCommand(ctx, repo, "docker", "image", "rm", "--no-prune", image.tag)
		if removed.Err != nil {
			errs = append(errs, fmt.Errorf("release runtime runner tag %s: %w: %s", image.tag, removed.Err, strings.TrimSpace(removed.Stderr)))
			continue
		}
		delete(r.images, key)
	}
	return errors.Join(errs...)
}

func (r *linuxRuntimeExecutor) run(ctx context.Context, repo, cacheDir string, profile BuildProfile, args []string) (result commandResult) {
	if r == nil || profile.RuntimeRunnerImage == "" {
		return commandResult{Err: fmt.Errorf("pinned runtime runner was not prepared"), ExitCode: -1}
	}
	if _, err := parseContentImageID(profile.RuntimeRunnerImage); err != nil {
		return commandResult{Err: fmt.Errorf("pinned runtime runner image: %w", err), ExitCode: -1}
	}
	receiptDir := profile.RuntimeScratchDir
	if receiptDir == "" {
		return commandResult{Err: fmt.Errorf("pinned runtime has no scoped receipt directory"), ExitCode: -1}
	}
	uid, gid, userSpec, err := runtimeRunnerHostUser(os.Getuid(), os.Getgid())
	if err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return commandResult{Err: fmt.Errorf("create pinned runtime cache: %w", err), ExitCode: -1}
	}
	for name, path := range map[string]string{"cache": cacheDir, "receipt": receiptDir} {
		if err := validateRuntimeRunnerWritableDir(path, uid); err != nil {
			return commandResult{Err: fmt.Errorf("pinned runtime %s directory: %w", name, err), ExitCode: -1}
		}
	}
	cacheMountDir, err := runtimeRunnerCacheMountDir(cacheDir, runtime.GOOS, uid)
	if err != nil {
		return commandResult{Err: fmt.Errorf("pinned runtime cache mount boundary: %w", err), ExitCode: -1}
	}
	defer func() {
		if _, err := runtimeRunnerCacheMountDir(cacheDir, runtime.GOOS, uid); err != nil {
			boundaryErr := fmt.Errorf("pinned runtime cache mount boundary changed during execution: %w", err)
			result.Err = errors.Join(result.Err, boundaryErr)
			result.ExitCode = -1
		}
	}()
	socket, _, err := runtimeDockerSocket(ctx, repo)
	if err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	for _, path := range []string{repo, cacheDir, cacheMountDir, receiptDir, socket} {
		if !filepath.IsAbs(path) || strings.ContainsAny(path, ",\r\n\x00") {
			return commandResult{Err: fmt.Errorf("runtime runner mount path %q is unsafe", path), ExitCode: -1}
		}
	}
	hostArgs, err := runtimeRunnerDockerHostArgs(runtime.GOOS, linuxDockerBridgeIPv4(), os.Getenv(runtimeRunnerNetworkEnv))
	if err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	socketUID, socketGID, err := runtimeDockerSocketContainerIdentity(ctx, repo, profile.RuntimeRunnerImage, profile.RuntimeRunner.Platform, socket, userSpec)
	if err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	if socketUID == uid || socketGID == gid {
		return commandResult{Err: fmt.Errorf("docker socket owner/group overlaps the shipped process primary identity"), ExitCode: -1}
	}
	passwdFile, groupFile, err := runtimeRunnerNSSFiles(receiptDir, uid, gid)
	if err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	dockerArgs := []string{
		"run", "--rm", "--pull=never", "--platform", profile.RuntimeRunner.Platform,
	}
	dockerArgs = append(dockerArgs, hostArgs...)
	dockerArgs = append(dockerArgs, runtimeRunnerIsolationArgs()...)
	dockerArgs = append(dockerArgs,
		"--workdir", repo,
		"--mount", "type=bind,src="+repo+",dst="+repo+",readonly",
		"--mount", "type=bind,src="+cacheMountDir+",dst="+cacheMountDir,
		"--mount", "type=bind,src="+socket+",dst=/var/run/docker.sock",
		"--mount", "type=bind,src="+passwdFile+",dst=/etc/passwd,readonly",
		"--mount", "type=bind,src="+groupFile+",dst=/etc/group,readonly",
	)
	dockerArgs = append(dockerArgs, runtimeRunnerScratchArgs(receiptDir, uid, gid)...)
	dockerArgs = append(dockerArgs, runtimeRunnerPGArchiveArgs(filepath.Join(os.TempDir(), "trstctl-pg-bin"))...)
	dockerArgs = append(dockerArgs, runtimeRunnerGoEnvironment(profile, cacheDir)...)
	dockerArgs = append(dockerArgs,
		"--env", "DOCKER_HOST=unix:///var/run/docker.sock",
		"--env", "TRSTCTL_RUNTIME_DOCKER_HOST=host.docker.internal",
	)
	keys := make([]string, 0, len(profile.RuntimeEnv))
	for key := range profile.RuntimeEnv {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	// Gate-issued values (the expectations carry the broker token) reach the
	// container through the docker client's own environment: "--env NAME"
	// forwards the value without putting it in an argument list another local
	// user can read.
	forwarded := make([]string, 0, len(keys)+1)
	for _, key := range keys {
		dockerArgs = append(dockerArgs, "--env", key)
		forwarded = append(forwarded, key+"="+profile.RuntimeEnv[key])
	}
	if profile.RuntimeBroker == nil || profile.RuntimeBroker.clientEndpoint() == "" || profile.RuntimeBroker.token == "" {
		return commandResult{Err: fmt.Errorf("pinned runtime has no authenticated parent broker"), ExitCode: -1}
	}
	preflightArgs := append([]string(nil), dockerArgs...)
	preflightArgs = append(preflightArgs,
		"--env", "TRSTCTL_DOD_PREFLIGHT_CACHE="+cacheDir,
		"--env", "TRSTCTL_DOD_PREFLIGHT_RECEIPTS="+receiptDir,
		"--env", "TRSTCTL_DOD_PREFLIGHT_SHORT_TMP="+dodproof.RuntimeTempDir,
		"--env", "TRSTCTL_DOD_PREFLIGHT_BROKER="+profile.RuntimeBroker.clientEndpoint()+"/healthz",
		"--env", "TRSTCTL_DOD_PREFLIGHT_TOKEN",
		"--env", "TRSTCTL_DOD_PREFLIGHT_UID="+strconv.FormatUint(uint64(uid), 10),
		"--env", "TRSTCTL_DOD_PREFLIGHT_GID="+strconv.FormatUint(uint64(gid), 10),
		"--env", "TRSTCTL_DOD_PREFLIGHT_SOCKET_GID="+strconv.FormatUint(uint64(socketGID), 10),
		"--env", "TRSTCTL_DOD_PREFLIGHT_SOCKET_UID="+strconv.FormatUint(uint64(socketUID), 10),
		"--env", "TRSTCTL_DOD_PREFLIGHT_PLATFORM="+profile.RuntimeRunner.Platform,
		"--entrypoint", "/usr/bin/setpriv",
		profile.RuntimeRunnerImage,
	)
	preflightArgs = append(preflightArgs, runtimeRunnerPrivilegeDropArgs(uid, gid, socketGID)...)
	preflightArgs = append(preflightArgs, "/usr/bin/python3", "-c", runtimeRunnerPreflightProgram())
	preflightEnv := append(append([]string(nil), forwarded...), "TRSTCTL_DOD_PREFLIGHT_TOKEN="+profile.RuntimeBroker.token)
	preflight := runHostCommandEnv(ctx, repo, preflightEnv, "docker", preflightArgs...)
	if preflight.Err != nil {
		return commandResult{
			Stdout: preflight.Stdout, Stderr: preflight.Stderr, ExitCode: preflight.ExitCode,
			Err: fmt.Errorf("pinned runtime module-cache/write/Docker/broker preflight: %w", preflight.Err),
		}
	}
	dockerArgs = append(dockerArgs, "--entrypoint", "/usr/bin/setpriv", profile.RuntimeRunnerImage)
	dockerArgs = append(dockerArgs, runtimeRunnerPrivilegeDropArgs(uid, gid, socketGID)...)
	dockerArgs = append(dockerArgs, "/usr/local/go/bin/go")
	dockerArgs = append(dockerArgs, args...)
	return runHostCommandEnv(ctx, repo, forwarded, "docker", dockerArgs...)
}

func runtimeRunnerIsolationArgs() []string {
	// Docker discards capabilities when --user selects a non-root UID. Start the
	// pinned setpriv entrypoint with only the capabilities needed to drop
	// identity/bounds and audit an unreadable process's descriptors. The audit
	// keeps CHECKPOINT_RESTORE for map_files, SYS_PTRACE plus DAC_READ_SEARCH
	// for /proc/PID/fd, SETGID to clear the Docker-socket group in the shipped
	// child, and SETPCAP to remove the extra audit capabilities from the child's
	// bounding set.
	// The preflight verifies the exact final masks.
	return []string{
		"--read-only",
		"--cap-drop", "ALL",
		"--cap-add", "CHECKPOINT_RESTORE",
		"--cap-add", "SYS_PTRACE",
		"--cap-add", "DAC_READ_SEARCH",
		"--cap-add", "SETUID",
		"--cap-add", "SETGID",
		"--cap-add", "SETPCAP",
		"--security-opt", "no-new-privileges",
		"--user", "0:0",
	}
}

func runtimeRunnerPrivilegeDropArgs(uid, gid, socketGID uint32) []string {
	return []string{
		"--reuid=" + strconv.FormatUint(uint64(uid), 10),
		"--regid=" + strconv.FormatUint(uint64(gid), 10),
		"--groups=" + strconv.FormatUint(uint64(socketGID), 10),
		"--inh-caps=+" + runtimeRunnerAuditCapabilities,
		"--ambient-caps=+" + runtimeRunnerAuditCapabilities,
		"--bounding-set=-all,+" + runtimeRunnerAuditCapabilities,
	}
}

func runtimeRunnerScratchArgs(receiptDir string, uid, gid uint32) []string {
	return []string{
		"--mount", "type=bind,src=" + receiptDir + ",dst=" + receiptDir,
		"--mount", "type=bind,src=" + receiptDir + ",dst=" + dodproof.RuntimeTempDir,
		"--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=2g,mode=1777",
		"--tmpfs", dodproof.RuntimeExecDir + ":rw,nosuid,nodev,exec,size=1g,mode=0700,uid=" +
			strconv.FormatUint(uint64(uid), 10) + ",gid=" + strconv.FormatUint(uint64(gid), 10),
		"--env", "HOME=" + dodproof.RuntimeTempDir,
		"--env", "TMPDIR=" + dodproof.RuntimeTempDir,
		// Docker Desktop may show the host receipt bind mount as root-owned to
		// the non-root proof process. The bundled PG archive guard must reject
		// that mount. Use the owned, executable tmpfs for its verified cache.
		"--env", "TRSTCTL_BUNDLED_PG_CACHE_ROOT=" + dodproof.RuntimeExecDir,
		"--env", dodproof.HostReceiptRootEnv + "=" + receiptDir,
		"--env", dodproof.RuntimeTempRootEnv + "=" + dodproof.RuntimeTempDir,
		"--env", dodproof.RuntimeExecRootEnv + "=" + dodproof.RuntimeExecDir,
	}
}

// runtimeRunnerPGArchiveArgs offers the host's cached bundled-PostgreSQL
// archive (scripts/ci/seed-bundled-pg-archive.sh puts the CI cache's copy at
// $TMPDIR/trstctl-pg-bin) to the proof process as a read-only archive source.
// Without it every census shard downloaded the archive from the Maven mirror,
// and parallel shards drew HTTP 429 (CI-L47). The process authenticates the
// archive against the committed SHA-256 and trusts nothing else in it.
func runtimeRunnerPGArchiveArgs(hostDir string) []string {
	info, err := os.Lstat(hostDir)
	if err != nil || !info.IsDir() {
		return nil
	}
	return []string{
		"--mount", "type=bind,src=" + hostDir + ",dst=" + runtimeRunnerPGArchiveDir + ",readonly",
		"--env", "TRSTCTL_BUNDLED_PG_ARCHIVE_DIR=" + runtimeRunnerPGArchiveDir,
	}
}

// runtimeRunnerPGArchiveDir is where the proof process sees that archive.
const runtimeRunnerPGArchiveDir = "/dod-pg-archive"

func runtimeRunnerGoEnvironment(profile BuildProfile, cacheDir string) []string {
	values := []string{
		"CGO_ENABLED=" + profile.CGOEnabled,
		"GOOS=" + profile.GOOS,
		"GOARCH=" + profile.GOARCH,
		"GOCACHE=" + cacheDir,
		dodproof.ShippedGoCacheEnv + "=" + cacheDir,
		"GOMODCACHE=/go/pkg/mod",
		"GOPROXY=off",
		"GOSUMDB=off",
		"GOPRIVATE=",
		"GONOPROXY=",
		"GONOSUMDB=",
		"GOENV=off",
		"GOTELEMETRY=off",
		"GOTOOLCHAIN=local",
		"GOWORK=off",
		"GOFLAGS=-mod=readonly",
		"PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	}
	args := make([]string, 0, len(values)*2)
	for _, value := range values {
		args = append(args, "--env", value)
	}
	return args
}

func runtimeRunnerPreflightProgram() string {
	// The closed Docker argv boundary correctly rejects literal CR/LF bytes.
	// Encode the reviewed constant, then decode it inside Python; the argv value
	// stays one line and no test/manifest-controlled text becomes executable.
	encoded := base64.StdEncoding.EncodeToString([]byte(runtimeRunnerPreflightScript))
	return "import base64;exec(base64.b64decode('" + encoded + "'))"
}

func runtimeDockerSocketContainerIdentity(ctx context.Context, repo, image, platform, socket, userSpec string) (uint32, uint32, error) {
	args := []string{
		"run", "--rm", "--pull=never", "--platform", platform, "--network", "none",
		"--security-opt", "no-new-privileges", "--user", userSpec,
		"--mount", "type=bind,src=" + socket + ",dst=/var/run/docker.sock",
		"--entrypoint", "/usr/bin/stat", image, "-c", "%u %g %a %F", "/var/run/docker.sock",
	}
	result := runHostCommand(ctx, repo, "docker", args...)
	if result.Err != nil {
		return 0, 0, fmt.Errorf("inspect mounted Docker socket identity: %w: %s", result.Err, strings.TrimSpace(result.Stderr+result.Stdout))
	}
	return parseRuntimeSocketIdentity(result.Stdout)
}

func parseRuntimeSocketIdentity(raw string) (uint32, uint32, error) {
	fields := strings.Fields(raw)
	if len(fields) != 4 || fields[3] != "socket" {
		return 0, 0, fmt.Errorf("mounted Docker endpoint metadata %q is not an exact Unix socket", strings.TrimSpace(raw))
	}
	uid, uidErr := strconv.ParseUint(fields[0], 10, 32)
	gid, gidErr := strconv.ParseUint(fields[1], 10, 32)
	mode, modeErr := strconv.ParseUint(fields[2], 8, 12)
	if uidErr != nil || gidErr != nil || modeErr != nil || mode&0o020 == 0 || mode&0o002 != 0 {
		return 0, 0, fmt.Errorf("mounted Docker socket owner/group/mode %q is not a bounded group-write boundary", strings.TrimSpace(raw))
	}
	return uint32(uid), uint32(gid), nil
}

func runtimeRunnerNSSFiles(receiptDir string, uid, gid uint32) (string, string, error) {
	if uid == 0 {
		return "", "", fmt.Errorf("runtime runner NSS identity cannot be root")
	}
	if !filepath.IsAbs(receiptDir) || strings.ContainsAny(receiptDir, ":\r\n\x00") {
		return "", "", fmt.Errorf("runtime runner NSS home %q is unsafe", receiptDir)
	}
	passwd := "root:x:0:0:root:/root:/usr/sbin/nologin\n" +
		fmt.Sprintf("dodrunner:x:%d:%d:DoD runtime runner:%s:/usr/sbin/nologin\n", uid, gid, receiptDir)
	group := "root:x:0:\n"
	if gid != 0 {
		group += fmt.Sprintf("dodrunner:x:%d:\n", gid)
	}
	write := func(name, content string) (string, error) {
		path := filepath.Join(receiptDir, name)
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
		if err != nil {
			return "", err
		}
		if _, err := file.WriteString(content); err != nil {
			_ = file.Close()
			return "", err
		}
		if err := file.Sync(); err != nil {
			_ = file.Close()
			return "", err
		}
		if err := file.Close(); err != nil {
			return "", err
		}
		return path, nil
	}
	passwdFile, err := write("runner.passwd", passwd)
	if err != nil {
		return "", "", fmt.Errorf("create scoped runner passwd: %w", err)
	}
	groupFile, err := write("runner.group", group)
	if err != nil {
		return "", "", fmt.Errorf("create scoped runner group: %w", err)
	}
	return passwdFile, groupFile, nil
}

// runtimeRunnerNetworkEnv selects the Linux runner's network. "bridge" runs it
// on Docker's bridge as Docker Desktop does on macOS: its hostname is its
// container ID and it can join networks a proof creates (the managed-key
// proof's private PostgreSQL network). It needs a host that routes the bridge
// gateway to loopback, as Desktop does (scripts/ci/route-docker-host-to-
// loopback.sh), so the parent's loopback-only broker and substrates stay
// unpublished. Unset or "host", the runner shares the host network.
const runtimeRunnerNetworkEnv = "TRSTCTL_DOD_RUNNER_NETWORK"

func runtimeRunnerDockerHostArgs(hostOS, bridgeIPv4, network string) ([]string, error) {
	if network != "" && network != "host" && network != "bridge" {
		return nil, fmt.Errorf("%s must be host or bridge, not %q", runtimeRunnerNetworkEnv, network)
	}
	switch hostOS {
	case "darwin":
		// Docker Desktop owns the host.docker.internal DNS record. Overriding it
		// with Linux's host-gateway token can resolve it inside the VM rather than
		// back to the macOS parent broker.
		return []string{"--network", "bridge"}, nil
	case "linux":
		if network == "bridge" {
			return []string{"--network", "bridge", "--add-host", "host.docker.internal:host-gateway"}, nil
		}
		// Native Linux has no Desktop proxy from the bridge gateway to host
		// loopback. Host networking plus an exact hosts entry preserves the
		// broker/emulator loopback boundary while making the container use the
		// same endpoints as the parent-owned proof processes.
		args := []string{"--network", "host", "--add-host", "host.docker.internal:127.0.0.1"}
		// Loopback stays the first answer. The Docker bridge gateway is the
		// second, for the proofs that need a literal private address
		// (plaintext Redis); only a substrate told to listen there does.
		if bridgeIPv4 != "" {
			args = append(args, "--add-host", "host.docker.internal:"+bridgeIPv4)
		}
		return args, nil
	default:
		return nil, fmt.Errorf("pinned runtime runner does not support Docker host routing on %s", hostOS)
	}
}

func runtimeRunnerHostUser(uid, gid int) (uint32, uint32, string, error) {
	if uid <= 0 || uint64(uid) > uint64(^uint32(0)) {
		return 0, 0, "", fmt.Errorf("cross-host runtime requires a non-root host owner UID, got %d", uid)
	}
	if gid < 0 || uint64(gid) > uint64(^uint32(0)) {
		return 0, 0, "", fmt.Errorf("cross-host runtime has invalid host owner GID %d", gid)
	}
	return uint32(uid), uint32(gid), strconv.Itoa(uid) + ":" + strconv.Itoa(gid), nil
}

func validateRuntimeRunnerWritableDir(path string, owner uint32) error {
	if !filepath.IsAbs(path) || strings.ContainsAny(path, ",\r\n\x00") {
		return fmt.Errorf("path %q is unsafe", path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%q is not a real directory", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%q mode %04o exposes the runner write boundary", path, info.Mode().Perm())
	}
	uid, _, _, ok := fileOwnership(info)
	if !ok || uid != owner {
		return fmt.Errorf("%q is not owned by runner UID %d", path, owner)
	}
	return nil
}

func runtimeRunnerCacheMountDir(cacheDir, hostOS string, owner uint32) (string, error) {
	if err := validateRuntimeRunnerWritableDir(cacheDir, owner); err != nil {
		return "", fmt.Errorf("cache directory: %w", err)
	}
	if filepath.Clean(cacheDir) != cacheDir {
		return "", fmt.Errorf("cache path %q is not clean", cacheDir)
	}
	switch hostOS {
	case "linux":
		return cacheDir, nil
	case "darwin":
		// Docker Desktop virtualizes the owner of a bind mount root as UID 0.
		// Mount one dedicated private parent so the non-root cache remains a
		// child with its real container-visible owner. Nothing else may share
		// this writable parent, and the same boundary is checked after the run.
		parent := filepath.Dir(cacheDir)
		if parent == cacheDir || parent == string(filepath.Separator) {
			return "", fmt.Errorf("cache %q has no dedicated private parent", cacheDir)
		}
		if err := validateRuntimeRunnerWritableDir(parent, owner); err != nil {
			return "", fmt.Errorf("dedicated cache parent: %w", err)
		}
		entries, err := os.ReadDir(parent)
		if err != nil {
			return "", fmt.Errorf("read dedicated cache parent: %w", err)
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(cacheDir) || !entries[0].IsDir() || entries[0].Type()&os.ModeSymlink != 0 {
			names := make([]string, 0, len(entries))
			for _, entry := range entries {
				names = append(names, entry.Name())
			}
			return "", fmt.Errorf("dedicated cache parent %q contains %v, want only real directory %q", parent, names, filepath.Base(cacheDir))
		}
		return parent, nil
	default:
		return "", fmt.Errorf("pinned runtime cache mount does not support host OS %s", hostOS)
	}
}

func runtimeRunnerGoVersion(repo string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(repo, "go.mod")) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
	if err != nil {
		return "", fmt.Errorf("read runtime runner go.mod: %w", err)
	}
	toolchain := ""
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "toolchain") {
			continue
		}
		fields := strings.Fields(line)
		if rawLine != line || len(fields) != 2 || fields[0] != "toolchain" || line != "toolchain "+fields[1] || toolchain != "" {
			return "", fmt.Errorf("go.mod toolchain directive is duplicated or not one exact active line")
		}
		toolchain = fields[1]
	}
	if !strings.HasPrefix(toolchain, "go") {
		return "", fmt.Errorf("go.mod has no exact toolchain directive")
	}
	version := strings.TrimPrefix(toolchain, "go")
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("toolchain %q is not an exact three-component numeric Go version", toolchain)
	}
	for _, part := range parts {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return "", fmt.Errorf("toolchain %q is not an exact three-component numeric Go version", toolchain)
		}
	}
	return version, nil
}

func runtimeRunnerBaseReference(repo string) (string, error) {
	path, err := safeRepoPath(repo, runtimeRunnerBaseFile)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("inspect committed runtime runner base: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > 256 {
		return "", fmt.Errorf("committed runtime runner base is not a bounded regular file")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- developer tool reading the repo paths it is pointed at (CWE-22)
	if err != nil {
		return "", fmt.Errorf("read committed runtime runner base: %w", err)
	}
	version, err := runtimeRunnerGoVersion(repo)
	if err != nil {
		return "", err
	}
	prefix := "golang:" + version + "-bookworm@"
	if len(raw) <= len(prefix)+1 || raw[len(raw)-1] != '\n' {
		return "", fmt.Errorf("runtime runner base must be exactly %ssha256:<64 lowercase hex> plus one newline", prefix)
	}
	value := string(raw[:len(raw)-1])
	if !strings.HasPrefix(value, prefix) {
		return "", fmt.Errorf("runtime runner base must be exactly %ssha256:<64 lowercase hex> plus one newline", prefix)
	}
	digest := value[len(prefix):]
	if !digestPattern.MatchString(digest) || string(raw) != prefix+digest+"\n" {
		return "", fmt.Errorf("runtime runner base digest %q is not exact lowercase sha256", digest)
	}
	return value, nil
}

func parseContentImageID(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if !digestPattern.MatchString(value) {
		return "", fmt.Errorf("%q is not sha256:<64 lowercase hex>", value)
	}
	return value, nil
}

func runtimeDockerSocket(ctx context.Context, repo string) (string, uint32, error) {
	host := strings.TrimSpace(os.Getenv("DOCKER_HOST"))
	if host == "" {
		result := runHostCommand(ctx, repo, "docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
		if result.Err != nil {
			return "", 0, fmt.Errorf("inspect Docker socket: %w: %s", result.Err, strings.TrimSpace(result.Stderr+result.Stdout))
		}
		host = strings.TrimSpace(result.Stdout)
	}
	if !strings.HasPrefix(host, "unix://") {
		return "", 0, fmt.Errorf("runtime runner requires a local Unix Docker socket, got %q", host)
	}
	path := strings.TrimPrefix(host, "unix://")
	info, err := os.Stat(path) // #nosec G703 -- developer tool probing repo/toolchain paths, not a served binary (CWE-22)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		return "", 0, fmt.Errorf("docker endpoint %q is not an accessible Unix socket: %w", path, err)
	}
	_, gid, _, ok := fileOwnership(info)
	if !ok {
		return "", 0, fmt.Errorf("cannot read Docker socket group for %q", path)
	}
	return path, gid, nil
}

func runHostCommand(ctx context.Context, dir, name string, args ...string) commandResult {
	return runHostCommandEnv(ctx, dir, nil, name, args...)
}

// runHostCommandEnv runs a reviewed host command with extra NAME=value
// entries in its own environment, for values that must stay out of argv.
func runHostCommandEnv(ctx context.Context, dir string, extraEnv []string, name string, args ...string) commandResult {
	if err := validateHostCommand(name, args); err != nil {
		return commandResult{Err: err, ExitCode: -1}
	}
	command := exec.CommandContext(ctx, name, args...) // #nosec G204 G702 -- developer tool running fixed toolchain commands over the repo (CWE-78)
	command.Dir = dir
	if len(extraEnv) > 0 {
		command.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := commandResult{Stdout: stdout.String(), Stderr: stderr.String(), Err: err}
	if err != nil {
		result.ExitCode = -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			result.ExitCode = exitErr.ExitCode()
		}
	}
	return result
}

// validateHostCommand is the reviewed argv boundary for the parent-side Docker
// operations required by the census runner and broker. It never accepts a shell,
// an arbitrary executable, or a new Docker command without an explicit review.
func validateHostCommand(name string, args []string) error {
	if name != "docker" || len(args) == 0 || !reviewedHostDockerCommands[args[0]] {
		return fmt.Errorf("unreviewed DoD host command %q %q", name, args)
	}
	for _, arg := range args {
		if strings.ContainsAny(arg, "\r\n\x00") {
			return fmt.Errorf("DoD host command contains an unsafe argument")
		}
	}
	return nil
}

// linuxDockerBridgeIPv4 is the Docker bridge gateway's private IPv4 on a Linux
// parent, or "" when there is none (another OS, or no docker0 bridge).
func linuxDockerBridgeIPv4() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	iface, err := net.InterfaceByName("docker0")
	if err != nil {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, addr := range addrs {
		if network, ok := addr.(*net.IPNet); ok {
			if v4 := network.IP.To4(); v4 != nil && v4.IsPrivate() {
				return v4.String()
			}
		}
	}
	return ""
}
