// SPDX-License-Identifier: BUSL-1.1

package tokentest

import (
	"testing"
	"time"
)

func TestDockerTimeoutReportsOnlyObservedStage(t *testing.T) {
	const private = "test-only-private-value"
	for _, tc := range []struct {
		name, op, progress, want string
	}{
		{"no progress", "build", "", "build exceeded 5m0s. No recognized build progress"},
		{"base image", "build", "#2 [internal] load metadata for golang", "build exceeded 5m0s. Last observed step: base image metadata"},
		{"download", "build", "#2 [internal] load metadata for golang\n#7 0.2 Updating and loading repositories:\n#7 1.2 Repositories loaded.\n#7 2.1 Total size of inbound packages is 80 MiB. Need to download 80 MiB.\n#7 2.2 [ 1/45] gcc", "build exceeded 5m0s. Last observed step: package download"},
		{"mirror timeout", "build", "#7 12.79 Total size of inbound packages is 80 MiB.\n#7 53.29 >>> Curl error (28): Timeout was reached for https://" + private, "build exceeded 5m0s. Last observed step: package download. A transfer timed out"},
		{"rpm", "build", "#7 0.2 Updating and loading repositories:\n#7 1.2 Running transaction\n#7 2.3 [ 3/49] Installing gcc", "build exceeded 5m0s. Last observed step: package installation"},
		{"metadata", "build", "#7 0.156 Updating and loading repositories:", "build exceeded 5m0s. Last observed step: package metadata"},
		{"go", "build", "#8 [stage-1 3/3] COPY --from=go /usr/local/go /usr/local/go", "build exceeded 5m0s. Last observed step: Go toolchain copy"},
		{"load", "build", "#9 exporting layers\n#9 unpacking to moby-dangling@sha256:abcdef", "build exceeded 5m0s. Last observed step: image unpack"},
		{"export", "build", "#9 exporting to image", "build exceeded 5m0s. Last observed step: image export"},
		{"apt", "build", "#3 [2/2] RUN apt-get update && apt-get install", "build exceeded 5m0s. Last observed step: package setup"},
		{"run", "run", "#7 0.156 Updating and loading repositories:", "run exceeded 5m0s"},
		{"probe", "version", "", "version exceeded 5m0s"},
		{"invalid", private, private, "command exceeded 5m0s"},
		{"empty", "", "", "command exceeded 5m0s"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{tc.op, private}
			if tc.op == "" {
				args = nil
			}
			got := DockerTimeout(args, 5*time.Minute, []byte(tc.progress+"\n"+private))
			if got != "docker "+tc.want {
				t.Errorf("unexpected diagnostic %q", got)
			}
		})
	}
}
