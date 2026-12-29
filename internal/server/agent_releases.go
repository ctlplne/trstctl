// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net/http"
	"os"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/bulkhead"
)

// releaseFolders are the folders that builds are served from: the operator's
// own first, and the package's beside it.
func releaseFolders(configured, packaged string) fleet.Releases {
	var folders fleet.Releases
	if configured != "" {
		folders = append(folders, configured)
	}
	if info, err := os.Stat(packaged); err == nil && info.IsDir() && packaged != configured {
		folders = append(folders, packaged)
	}
	return folders
}

const (
	// downloadRetryAfter is what an agent is told to wait when every download
	// place is taken.
	downloadRetryAfter = "15"
	// A download has to keep this speed after the first grace, or it is ended:
	// a slow reader must not keep a place. A build is below 100 MB, so the
	// slowest accepted download of one ends within an hour.
	downloadMinBytesPerSecond = 32 << 10
	downloadGrace             = 30 * time.Second
	// downloadPlacesPerAddress is how many of the places one address may hold,
	// so that a few slow connections cannot keep every agent from its build. A
	// site behind one address shares them: its agents wait their turn.
	downloadPlacesPerAddress = 4
)

// agentDownloads puts the release downloads behind their own places, and few of
// them for each address.
func agentDownloads(set *bulkhead.Set, releases http.Handler) http.Handler {
	return newClientConcurrencyLimit(downloadPlacesPerAddress).wrapEvery(
		bulkheadHandlerRetryAfter(set, bulkhead.SubsystemAgentDownloads, downloadRetryAfter, releases), downloadRetryAfter)
}

// releaseDownloads serves the builds that a release lists, and nothing else.
// They are public and signed, so no login is asked: an agent checks the
// publisher's signature, whoever it got the bytes from.
func releaseDownloads(releases fleet.Releases, bytesPerSecond int64, grace time.Duration) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("file")
		file, err := releases.Open(r.PathValue("version"), name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer func() { _ = file.Close() }()
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		paced := &pacedWriter{ResponseWriter: w, control: http.NewResponseController(w),
			start: time.Now(), grace: grace, rate: bytesPerSecond}
		http.ServeContent(paced, r, name, info.ModTime(), file)
	})
}

// pacedWriter moves the write deadline with every piece: it may take as long as
// the bytes sent so far need at the lowest accepted speed.
type pacedWriter struct {
	http.ResponseWriter
	control *http.ResponseController
	start   time.Time
	grace   time.Duration
	rate    int64
	sent    int64
}

func (p *pacedWriter) Write(b []byte) (int, error) {
	p.sent += int64(len(b))
	allowed := p.grace + time.Duration(float64(p.sent)/float64(p.rate)*float64(time.Second))
	_ = p.control.SetWriteDeadline(p.start.Add(allowed))
	return p.ResponseWriter.Write(b)
}
