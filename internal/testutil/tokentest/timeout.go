// SPDX-License-Identifier: BUSL-1.1

package tokentest

import (
	"fmt"
	"strings"
	"time"
)

// DockerTimeout reports the last recognizable build milestone. BuildKit may
// run steps concurrently, so a milestone does not identify the cause. Never
// echo raw logs or run arguments, which can include token setup credentials.
func DockerTimeout(args []string, timeout time.Duration, output []byte) string {
	op := "command"
	if len(args) > 0 {
		switch args[0] {
		case "build", "version", "run":
			op = args[0]
		}
	}
	msg := fmt.Sprintf("docker %s exceeded %s", op, timeout)
	if op != "build" {
		return msg
	}
	transferTimeout := false
	stage := ""
	for line := range strings.SplitSeq(string(output), "\n") {
		switch {
		case strings.Contains(line, "Curl error (28):"):
			transferTimeout = true
		case strings.Contains(line, "load metadata for "):
			stage = "base image metadata"
		case strings.Contains(line, "] FROM "):
			stage = "base image pull"
		case strings.Contains(line, "] RUN dnf "), strings.Contains(line, "] RUN apt-get "):
			stage = "package setup"
		case strings.Contains(line, "Updating and loading repositories:"):
			stage = "package metadata"
		case strings.Contains(line, "Repositories loaded."):
			stage = "dependency resolution"
		case strings.Contains(line, "Total size of inbound packages"):
			stage = "package download"
		case strings.Contains(line, "Running transaction"):
			stage = "package installation"
		case strings.Contains(line, "] COPY --from=go /usr/local/go"):
			stage = "Go toolchain copy"
		case strings.Contains(line, "exporting to image"), strings.Contains(line, "exporting layers"):
			stage = "image export"
		case strings.Contains(line, "unpacking to "):
			stage = "image unpack"
		}
	}
	if stage == "" {
		msg += ". No recognized build progress"
	} else {
		msg += ". Last observed step: " + stage
	}
	if transferTimeout {
		msg += ". A transfer timed out"
	}
	return msg
}
