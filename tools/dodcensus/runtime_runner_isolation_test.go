// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuntimeRunnerConcurrentPreparationKeepsEachImage(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	m, err := loadManifest(filepath.Join(repo, shippedManifestPath))
	if err != nil {
		t.Fatal(err)
	}
	profile := m.BuildProfiles["static"]
	dir := t.TempDir()
	files, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = files.Close() }()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("RUNNER_FIXTURE", dir)
	// Model a containerd image store. Reassigning the only tag drops
	// the old index, even though the two builds used identical inputs.
	writeFile(t, dir, "docker", `#!/usr/bin/env python3
import os, pathlib, sys
root = pathlib.Path(os.environ["RUNNER_FIXTURE"])
args = sys.argv[1:]
def reference(tag):
    assert tag.startswith("trstctl-dod-runtime-runner:") and "/" not in tag
    return root / tag
if args[0] == "build":
    tag = args[args.index("-t")+1]
    n = len(list(root.glob("built-*"))) + 1
    (root / ("built-%s" % n)).write_text(tag)
    reference(tag).write_text("sha256:%064x" % n)
elif args[:2] == ["image", "inspect"]:
    digest = reference(args[-1]).read_text()
    print(digest, "linux/amd64") if ".Os" in args[2] else print(digest)
elif args[:3] == ["image","rm","--no-prune"] and len(args) == 4:
    reference(args[3]).unlink()
else:
    raise AssertionError(args)
`, 0o700)
	first, second := newLinuxRuntimeExecutor(), newLinuxRuntimeExecutor()
	prepare := func(r *linuxRuntimeExecutor) string {
		t.Helper()
		id, err := r.prepare(t.Context(), repo, profile)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	tag := func(n string) string {
		t.Helper()
		value, err := files.ReadFile("built-" + n)
		if err != nil {
			t.Fatal(err)
		}
		return string(value)
	}
	check := func(name, expected string) {
		t.Helper()
		value, err := files.ReadFile(name)
		if err != nil || string(value) != expected {
			t.Fatalf("tag %s no longer retains %s, got %q (%v)", name, expected, value, err)
		}
	}
	a, b := prepare(first), prepare(second)
	if a == b || tag("1") == tag("2") {
		t.Fatal("independent runs shared a Docker tag or did not build independently")
	}
	if prepare(first) != a {
		t.Fatal("first runner was rebuilt mid-census")
	}
	check(tag("1"), a)
	check(tag("2"), b)
	if err := second.release(repo); err != nil {
		t.Fatal(err)
	}
	if _, err := files.Stat(tag("2")); !os.IsNotExist(err) {
		t.Fatalf("second runner tag survived cleanup: %v", err)
	}
	check(tag("1"), a)
	if err := second.release(repo); err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, tag("1"), b, 0o600)
	if err := first.release(repo); err == nil {
		t.Fatal("cleanup accepted a reassigned tag")
	}
	check(tag("1"), b)
	writeFile(t, dir, tag("1"), a, 0o600)
	if err := first.release(repo); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeRunnerPingChecksCompleteResponse(t *testing.T) {
	_, block, ok := strings.Cut(runtimeRunnerPreflightScript, "daemon = socket.socket(")
	if !ok {
		t.Fatal("missing socket preflight")
	}
	block, _, ok = strings.Cut(block, "request = urllib.request.Request(")
	if !ok {
		t.Fatal("missing end of socket preflight")
	}
	// Exercise the actual preflight with deterministic transport boundaries.
	const fixture = `import io, http.client, socket, sys
class Wire(io.RawIOBase):
    def __init__(self, data, step):
        self.data = data
        self.step = step
    def readable(self): return True
    def readinto(self, buf):
        n = min(len(self.data),len(buf),self.step)
        buf[:n], self.data = self.data[:n], self.data[n:]
        return n
    def recv(self,n): return self.read(n)
    def makefile(self,mode): return io.BufferedReader(self)
    def settimeout(self,x): assert 0 < x <= 5
    def connect(self,path): assert path == "/var/run/docker.sock"
    def sendall(self,b): assert b == b"GET /_ping HTTP/1.0\r\n\r\n"
script = sys.stdin.read()
def check(data, step, want):
    wire = Wire(data, step)
    socket.socket = lambda *a: wire
    try:
        exec(script, globals(), {})
        actual = True
    except (RuntimeError,OSError,http.client.HTTPException):
        actual = False
    assert wire.closed and actual == want, (data,step,want)
head = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\n"
for step in (4096, len(head), 1):
    check(head+b"OK",step,True)
    check(head+b"O",step,False)
    check(head+b"NO",step,False)
    check(b"HTTP/1.0 500 Error\r\nX-Note: 200 OK\r\n\r\nOK",step,False)
    check(b"HTTP/1.0 200 OK\r\n\r\nNOT OK",step,False)
    check(b"HTTP/1.0 200 OK\r\nContent-Length: 6\r\n\r\nOK",step,False)
`
	cmd := exec.CommandContext(t.Context(), "python3", "-c", fixture)
	cmd.Stdin = strings.NewReader("daemon = socket.socket(" + block)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Docker preflight: %v\n%s", err, out)
	}
}
