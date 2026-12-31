// SPDX-License-Identifier: BUSL-1.1

package perf

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestProcessFDCountPreservesProcFastPath(t *testing.T) {
	for _, count := range []int{0, 4} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			entries := make([]os.DirEntry, count)
			got, err := readProcessOpenFDCount(123, func(path string) ([]os.DirEntry, error) {
				if path != "/proc/123/fd" {
					t.Fatalf("proc path = %q", path)
				}
				return entries, nil
			}, func(string, ...string) ([]byte, error) {
				t.Fatal("readable proc descriptors must not invoke lsof")
				return nil, nil
			})
			if got != count || err != nil {
				t.Fatalf("count=%d err=%v, want %d", got, err, count)
			}
		})
	}
}

func TestProcessFDCountLsofFallback(t *testing.T) {
	unavailable := errors.New("descriptor observation unavailable")
	for _, tc := range []struct {
		name, output string
		commandErr   error
		count        int
		wantErr      bool
	}{
		{name: "numeric descriptors only", output: "p123\nfcwd\nftxt\nftxt\nfmem\nf0\nf1\nf2\nf10000\nf10000\n", count: 4},
		{name: "empty successful command", wantErr: true},
		{name: "only mappings", output: "p123\nfcwd\nftxt\n", wantErr: true},
		{name: "missing PID", output: "f0\nf1\n", wantErr: true},
		{name: "wrong PID", output: "p999\nf0\nf1\n", wantErr: true},
		{name: "second PID", output: "p123\nf0\np456\nf1\n", wantErr: true},
		{name: "valid pseudo references", output: "p123\nfcwd\nftxt\nfmem\nfmmap\nfrtd\nffp.123\nf0\nf1\n", count: 2},
		{name: "FD information error", output: "p123\nf0\nferr\n", wantErr: true},
		{name: "unreadable descriptor directory after numeric", output: "p123\nf0\nfNOFD\n", wantErr: true},
		{name: "unreadable descriptor directory before numeric", output: "p123\nfNOFD\nf0\n", wantErr: true},
		{name: "malformed numeric field", output: "p123\nf0\nf3u\n", wantErr: true},
		{name: "overflow numeric field", output: "p123\nf0\nf18446744073709551616\n", wantErr: true},
		{name: "failed partial command", output: "p123\nf0\nf1\n", commandErr: unavailable, wantErr: true},
		{name: "missing tool or timeout", commandErr: unavailable, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got, err := readProcessOpenFDCount(123, func(string) ([]os.DirEntry, error) { return nil, os.ErrNotExist }, func(name string, args ...string) ([]byte, error) {
				calls++
				want := []string{"-nP", "-a", "-p", "123", "-Fpf"}
				if name != "lsof" || !reflect.DeepEqual(args, want) {
					t.Fatalf("command=%s %q", name, args)
				}
				return []byte(tc.output), tc.commandErr
			})
			if got != tc.count || (err != nil) != tc.wantErr || calls != 1 {
				t.Fatalf("count=%d err=%v calls=%d, want count=%d error=%v", got, err, calls, tc.count, tc.wantErr)
			}
			if tc.commandErr != nil && !errors.Is(err, tc.commandErr) {
				t.Fatalf("lost command failure: %v", err)
			}
		})
	}
	for _, pid := range []int{0, -1} {
		if got, err := ProcessOpenFDCount(pid); got != 0 || err == nil {
			t.Fatalf("invalid PID %d: count=%d err=%v", pid, got, err)
		}
	}
}

func TestProcessFDCountTracksOwnedChildFiles(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestProcessFDCountChildHelper$", "--", "perf-fd-child") // #nosec G204 -- test executes its own binary as an owned child (CWE-78)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close(); cancel(); _ = cmd.Wait() })
	lines := bufio.NewReader(output)
	expect := func(want string) {
		t.Helper()
		got, err := lines.ReadString('\n')
		if err != nil || strings.TrimSpace(got) != want {
			t.Fatalf("child signal=%q err=%v, want %q", got, err, want)
		}
	}
	expect("ready")
	before, err := ProcessOpenFDCount(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(input, "open\n"); err != nil {
		t.Fatal(err)
	}
	expect("opened")
	after, err := ProcessOpenFDCount(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("owned child descriptors: before=%d after=%d delta=%d", before, after, after-before)
	if before <= 0 || after < before+32 {
		t.Fatalf("counter missed 32 held child files: before=%d after=%d", before, after)
	}
}

func TestProcessFDCountChildHelper(t *testing.T) {
	marker := slices.Index(os.Args, "--")
	if marker < 0 || len(os.Args) != marker+2 || os.Args[marker+1] != "perf-fd-child" {
		return
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		os.Exit(2)
	}
	var files []*os.File
	for range 32 {
		f, err := os.Open(os.DevNull)
		if err != nil {
			os.Exit(3)
		}
		files = append(files, f)
	}
	fmt.Println("opened")
	_, _ = io.Copy(io.Discard, os.Stdin)
	for _, file := range files {
		_ = file.Close()
	}
	os.Exit(0)
}

func TestFDGrowthStillFailsOriginalSoakBudget(t *testing.T) {
	for _, slope := range []float64{2, 3} {
		series := SyntheticHealthySeries(10, time.Minute)
		for i := range series {
			series[i].OpenFDs = 128 + float64(i)*slope
		}
		report, err := AnalyzeSoak("fd-control", series, DefaultSoakThresholds())
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, trend := range report.Trends {
			if trend.Metric == "fd_growth" {
				found = true
				if trend.Limit != 2 || trend.OK != (slope == 2) {
					t.Fatalf("slope=%g trend=%+v", slope, trend)
				}
			}
		}
		if !found || report.Summary.OK != (slope == 2) {
			t.Fatalf("slope=%g summary=%+v", slope, report.Summary)
		}
	}
}
