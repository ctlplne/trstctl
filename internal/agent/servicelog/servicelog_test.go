// SPDX-License-Identifier: BUSL-1.1

package servicelog_test

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/servicelog"
)

func TestFileStaysBoundedAndKeepsOneOlderFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	open := func() *servicelog.File {
		f, err := servicelog.OpenFile(path, 100)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	f := open()
	for i := range 30 {
		if i == 15 { // a restart continues the file
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			f = open()
		}
		if _, err := fmt.Fprintf(f, "line %02d of the log\n", i); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	var all []byte
	for _, name := range []string{path + ".1", path} {
		raw, err := os.ReadFile(name) // #nosec G304 -- a file of this test (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) == 0 || len(raw) > 100 {
			t.Fatalf("%s holds %d bytes, want 1 to 100", name, len(raw))
		}
		all = append(all, raw...)
	}
	lines := strings.Split(strings.TrimSpace(string(all)), "\n")
	for i, line := range lines {
		if want := fmt.Sprintf("line %02d of the log", 30-len(lines)+i); line != want {
			t.Fatalf("kept line %d = %q, want %q", i, line, want)
		}
	}
	if _, err := os.Stat(path + ".2"); !os.IsNotExist(err) {
		t.Fatalf("a second older file exists: %v", err)
	}
}

// Every line that the program prints has to arrive, with addresses scrubbed,
// and the last one is kept for the event that names why the program ended.
func TestRedirectKeepsBothStreams(t *testing.T) {
	stdout, stderr := os.Stdout, os.Stderr
	var out bytes.Buffer
	now := func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }
	c, err := servicelog.Redirect(&out, now)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("trstctl-agent: connected")
	log.Print("from the log package")
	fmt.Fprintln(os.Stderr, "trstctl-agent: fetch https://user:pw@host/build?token=abc failed")
	c.Close()
	if os.Stdout != stdout || os.Stderr != stderr {
		t.Fatal("the streams were not given back")
	}
	got := out.String()
	for _, want := range []string{"2026-01-02T03:04:05Z trstctl-agent: connected\n", "from the log package",
		"trstctl-agent: fetch https://host/build?… failed\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("log misses %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "pw@") || strings.Contains(got, "token=abc") {
		t.Errorf("an address kept its secret parts:\n%s", got)
	}
	if last := c.LastLine(); last != "trstctl-agent: fetch https://host/build?… failed" {
		t.Errorf("last line = %q", last)
	}
}

func TestEventsNameReasonAndLog(t *testing.T) {
	failed := servicelog.Failed("trstctl-agent: CA bundle: x can be changed by other accounts\n", `C:\log`)
	if failed.Level != servicelog.Error || failed.Text !=
		`trstctl agent ended with an error: CA bundle: x can be changed by other accounts (log: C:\log)` {
		t.Errorf("failed = %+v", failed)
	}
	for _, status := range []string{"begun", "upgraded", "rolled_back", "refused", "superseded", "failed"} {
		e := servicelog.Upgrade(status, "v1", "v2", "why https://a@b/c")
		if e.ID < 1 || e.ID > 1000 || e.Text == "" || strings.Contains(e.Text, "a@b") {
			t.Errorf("%s = %+v", status, e)
		}
	}
	if long := servicelog.Failed(strings.Repeat("x", 5000), ""); len(long.Text) > 1100 {
		t.Errorf("a long reason was not cut: %d bytes", len(long.Text))
	}
}
