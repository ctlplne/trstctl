// SPDX-License-Identifier: BUSL-1.1

package memlimit

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestContainerLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		want  int64
	}{
		"no control groups": {nil, 0},
		"container, version 2": {map[string]string{
			"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "536870912\n"}, 512 << 20},
		"unlimited, version 2": {map[string]string{
			"proc/self/cgroup": "0::/\n", "sys/fs/cgroup/memory.max": "max\n"}, 0},
		"systemd unit below a limited slice": {map[string]string{
			"proc/self/cgroup":                                       "0::/trstctl.slice/trstctl.service\n",
			"sys/fs/cgroup/trstctl.slice/memory.max":                 "1073741824\n",
			"sys/fs/cgroup/trstctl.slice/trstctl.service/memory.max": "max\n"}, 1 << 30},
		"the smallest limit on the way": {map[string]string{
			"proc/self/cgroup":             "0::/a/b\n",
			"sys/fs/cgroup/a/memory.max":   "3000\n",
			"sys/fs/cgroup/a/b/memory.max": "2000\n"}, 2000},
		"path outside the container's view": {map[string]string{
			"proc/self/cgroup": "0::/../../kubepods/pod1/x\n", "sys/fs/cgroup/memory.max": "268435456\n"}, 256 << 20},
		"version 1": {map[string]string{
			"proc/self/cgroup":                           "5:cpu,cpuacct:/docker/1\n4:memory:/docker/1\n",
			"sys/fs/cgroup/memory/memory.limit_in_bytes": "134217728\n"}, 128 << 20},
		"unlimited, version 1": {map[string]string{
			"proc/self/cgroup": "4:memory:/\n", "sys/fs/cgroup/memory/memory.limit_in_bytes": "9223372036854771712\n"}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			for file, content := range tc.files {
				at := filepath.Join(root, file)
				if err := os.MkdirAll(filepath.Dir(at), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(at, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if got := containerLimit(root); got != tc.want {
				t.Errorf("limit = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestApplyLeavesAnOperatorsSettingAlone(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	t.Cleanup(func() { debug.SetMemoryLimit(before) })
	t.Setenv("GOMEMLIMIT", "123MiB")
	if got := Apply(); got != 0 || debug.SetMemoryLimit(-1) != before {
		t.Errorf("Apply set %d over the operator's GOMEMLIMIT", got)
	}
	t.Setenv("GOMEMLIMIT", "")
	got, now := Apply(), debug.SetMemoryLimit(-1)
	if got == 0 && now != before || got != 0 && now != got {
		t.Errorf("Apply reported %d and the runtime holds %d", got, now)
	}
}
