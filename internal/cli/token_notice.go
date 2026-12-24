// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// tokenEndNotice tells the operator once per command that the API token in use has to be
// replaced. A script that uses one stops when it ends, and its log is where somebody looks.
type tokenEndNotice struct {
	next http.RoundTripper
	out  io.Writer
	once sync.Once
	// noticed keeps a note that the server sends with an answer to one line per command.
	noticed sync.Once
}

// withTokenEndNotice returns client with a tokenEndNotice. The caller's client stays as
// it is.
func withTokenEndNotice(client *http.Client, out io.Writer) *http.Client {
	if out == nil || client.Transport == nil {
		return client
	}
	noticing := *client
	noticing.Transport = &tokenEndNotice{next: client.Transport, out: out}
	return &noticing
}

func (n *tokenEndNotice) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := n.next.RoundTrip(req)
	if err != nil {
		return resp, err
	}
	if end, err := time.Parse(time.RFC3339, resp.Header.Get("Trstctl-Token-Expires")); err == nil {
		n.once.Do(func() {
			_, _ = fmt.Fprintf(n.out, "note: this API token ends %s, in %s. Before then make a new one (trstctl-cli access tokens create), use it wherever this one is used, and revoke this one.\n",
				end.UTC().Format("2006-01-02 15:04 UTC"), timeLeft(time.Until(end)))
		})
	}
	if notice := strings.TrimSpace(resp.Header.Get("Trstctl-Notice")); notice != "" {
		n.noticed.Do(func() { _, _ = fmt.Fprintf(n.out, "note: %s\n", notice) })
	}
	return resp, nil
}

func timeLeft(d time.Duration) string {
	if days := int(d / (24 * time.Hour)); days > 1 {
		return fmt.Sprintf("%d days", days)
	}
	return fmt.Sprintf("%d hours", max(int(d/time.Hour), 1))
}
