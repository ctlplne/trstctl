// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	fleet "trstctl.com/trstctl/internal/agentupgrade"
	"trstctl.com/trstctl/internal/crypto"
)

// Waits between two tries of one download. The control plane hands out a
// bounded number of downloads at once, so in a large batch most of a fleet is
// told to come back.
const (
	downloadFirstWait = 2 * time.Second
	downloadLongWait  = time.Minute
	downloadMaxWait   = 5 * time.Minute
	// downloadStall ends a connection that sends nothing for this long.
	downloadStall = time.Minute
)

// errRetryDownload marks a try that another one can follow: a busy control
// plane or a broken connection.
var errRetryDownload = errors.New("the download did not finish")

// download is one build being fetched into part, which keeps what has arrived,
// across tries and across restarts of the agent.
type download struct {
	client   *http.Client
	artifact fleet.Artifact
	part     string
	stall    time.Duration
	// asked is how long the control plane asked to wait.
	asked time.Duration
}

// partPrefix begins the name of an unfinished download in the guard's inbox.
const partPrefix = ".trstctl-agent-upgrade-"

// downloadUpgradeArtifact fetches the artifact next to its destination and
// verifies its digest. It asks again after 429, 503 and a broken connection,
// resuming where it stopped, until ctx ends or the download limit has passed.
// Time that the server asked it to wait does not count against the limit: the
// order is kept. It returns the staged temp path.
func (su *SelfUpgrade) downloadUpgradeArtifact(ctx context.Context, client *http.Client, artifact fleet.Artifact, destination string) (string, error) {
	// The client's overall limit would cut a long download; a connection that
	// stops sending is ended below instead.
	unbounded := *client
	unbounded.Timeout = 0
	d := &download{client: &unbounded, artifact: artifact, stall: orElse(su.DownloadStall, downloadStall),
		part: filepath.Join(filepath.Dir(destination), partPrefix+strings.ToLower(artifact.SHA256)+".part")}
	removeOtherDownloads(d.part)
	wait := orElse(su.DownloadWait, downloadFirstWait)
	resumed := false
	deadline := time.Now().Add(orElse(su.DownloadLimit, fleet.DownloadLimit))
	for {
		before := d.size()
		resumed = resumed || before > 0
		attempt, end := context.WithDeadline(ctx, deadline)
		err := d.try(attempt)
		end()
		switch {
		case err == nil:
			err = d.verify()
			if err == nil {
				return d.part, nil
			}
			_ = os.Remove(d.part)
			// A kept beginning can be of an earlier, broken try: once from
			// the start before the build is called wrong.
			if !resumed {
				return "", err
			}
			resumed = false
			continue
		case !errors.Is(err, errRetryDownload):
			_ = os.Remove(d.part)
			return "", err
		}
		if d.size() > before {
			wait = orElse(su.DownloadWait, downloadFirstWait)
		}
		pause := max(wait, d.asked)
		pause += rand.N(pause/2 + 1) // #nosec G404 -- spreads the retries of a fleet; nothing secret (CWE-338)
		if d.asked > 0 {
			deadline = deadline.Add(pause)
		}
		limit, stop := context.WithDeadline(ctx, deadline)
		select {
		case <-limit.Done():
			stop()
			return "", fmt.Errorf("%w: gave up: %w", err, limit.Err())
		case <-time.After(pause):
			stop()
		}
		wait = min(wait*2, downloadLongWait)
	}
}

func orElse(value, fallback time.Duration) time.Duration {
	if value > 0 {
		return value
	}
	return fallback
}

// removeOtherDownloads drops unfinished downloads of other builds.
func removeOtherDownloads(keep string) {
	others, _ := filepath.Glob(filepath.Join(filepath.Dir(keep), partPrefix+"*"))
	for _, other := range others {
		if other != keep {
			_ = os.Remove(other)
		}
	}
}

func (d *download) size() int64 {
	info, err := os.Lstat(d.part)
	if err != nil || !info.Mode().IsRegular() {
		return 0
	}
	return info.Size()
}

// try asks once for what is still missing and appends it.
func (d *download) try(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stalled := time.AfterFunc(d.stall, cancel)
	defer stalled.Stop()
	d.asked = 0
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.artifact.URL, nil)
	if err != nil {
		return fmt.Errorf("build artifact request: %w", err)
	}
	have := d.size()
	if have > 0 {
		req.Header.Set("Range", "bytes="+strconv.FormatInt(have, 10)+"-")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: fetch artifact: %w", errRetryDownload, err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusOK:
		have = 0
	case resp.StatusCode == http.StatusPartialContent &&
		strings.HasPrefix(resp.Header.Get("Content-Range"), "bytes "+strconv.FormatInt(have, 10)+"-"):
	case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable && have > 0:
		// What is kept is at least as long as the build: check it.
		return nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusBadGateway ||
		resp.StatusCode == http.StatusServiceUnavailable || resp.StatusCode == http.StatusGatewayTimeout:
		d.asked = retryAfter(resp.Header.Get("Retry-After"))
		return fmt.Errorf("%w: the server answered %d", errRetryDownload, resp.StatusCode)
	default:
		return fmt.Errorf("fetch artifact: unexpected status %d", resp.StatusCode)
	}
	return d.receive(resp.Body, have, stalled)
}

func (d *download) receive(body io.Reader, have int64, stalled *time.Timer) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_APPEND
	if have == 0 {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
		// A link in the folder's place would be followed: take it away.
		if err := os.Remove(d.part); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("stage artifact: %w", err)
		}
		flags |= os.O_EXCL
	}
	out, err := os.OpenFile(d.part, flags, 0o600) // #nosec G304 -- a fixed name, with the digest, in the guard's inbox (CWE-22)
	if err != nil {
		return fmt.Errorf("stage artifact: %w", err)
	}
	buffer := make([]byte, 256<<10)
	var failed error
	for failed == nil {
		n, readErr := body.Read(buffer)
		if n > 0 {
			stalled.Reset(d.stall)
			have += int64(n)
			if have > maxUpgradeArtifactBytes {
				failed = fmt.Errorf("artifact exceeds the %d-byte bound", int64(maxUpgradeArtifactBytes))
			} else if _, err := out.Write(buffer[:n]); err != nil {
				failed = fmt.Errorf("stage artifact: %w", err)
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil && failed == nil {
			failed = fmt.Errorf("%w: %w", errRetryDownload, readErr)
		}
	}
	if err := out.Close(); err != nil && failed == nil {
		failed = fmt.Errorf("stage artifact: %w", err)
	}
	return failed
}

func retryAfter(header string) time.Duration {
	seconds, err := strconv.Atoi(strings.TrimSpace(header))
	if err != nil || seconds < 0 {
		return 0
	}
	return min(time.Duration(seconds)*time.Second, downloadMaxWait)
}

// verify checks that the bytes are the published build. The digest decides
// whether these bytes become this machine's agent (AN-3: through
// internal/crypto like everything else).
func (d *download) verify() error {
	f, err := os.Open(d.part) // #nosec G304 -- the file just written (CWE-22)
	if err != nil {
		return err
	}
	digest, _, err := crypto.SHA256ReaderHex(f)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("hash artifact: %w", err)
	}
	if !strings.EqualFold(digest, d.artifact.SHA256) {
		return fmt.Errorf("%w: got %s", errUpgradeDigestMismatch, digest)
	}
	return os.Chmod(d.part, 0o700) // #nosec G302 -- the guard copies it before it installs it; 0700 keeps it private until then (CWE-276)
}
