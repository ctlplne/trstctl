// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"os"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
)

// packagedReleasesDir is where the control-plane package puts agent releases.
const packagedReleasesDir = "/usr/share/trstctl/agent-releases"

func releasesFolder(configured string) fleet.Releases {
	if configured != "" {
		return fleet.Releases(configured)
	}
	if info, err := os.Stat(packagedReleasesDir); err == nil && info.IsDir() {
		return fleet.Releases(packagedReleasesDir)
	}
	return ""
}

// releaseDownloads serves the builds that a release lists, and nothing else.
// They are public and signed, so no login is asked: an agent checks the
// publisher's signature, whoever it got the bytes from.
func releaseDownloads(releases fleet.Releases) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path, err := releases.File(r.PathValue("version"), r.PathValue("file"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		// A build is tens of megabytes and a thousand machines may fetch it
		// over slow links, so this download gets longer than other answers.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, path) // #nosec G304 -- a file that the release manifest lists (CWE-22)
	})
}
