// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/netsec"
)

// DefaultTimeout bounds one question to the authority, restarts included.
const DefaultTimeout = 10 * time.Second

const (
	attemptTimeout = 3 * time.Second
	retryPause     = 100 * time.Millisecond
)

// ErrRefused is wrapped by an answer that refused the signature.
var ErrRefused = errors.New("the approval authority refused")

// ErrUnreachable is wrapped when no authority answered in time.
var ErrUnreachable = errors.New("no approval authority answered")

// ClientConfig is how the control plane reaches its approval authorities.
type ClientConfig struct {
	// Addresses are host:port of one or two authorities, tried in this order.
	Addresses  []string
	ServerName string
	TLS        mtls.SignerPeerConfig
	Timeout    time.Duration
}

// Client asks the approval authority. It is a signing.SignTokenProvider.
type Client struct {
	addresses []string
	timeout   time.Duration
	http      *http.Client
	// preferred is the address that answered last.
	preferred atomic.Int32
}

// NewClient loads the control plane's side of the channel.
func NewClient(config ClientConfig) (*Client, error) {
	if len(config.Addresses) == 0 {
		return nil, errors.New("approval authority: no address")
	}
	for _, address := range config.Addresses {
		if _, _, err := net.SplitHostPort(address); err != nil {
			return nil, fmt.Errorf("approval authority address %q: %w", address, err)
		}
	}
	transport, err := mtls.PinnedHTTPTransport(config.TLS, config.ServerName)
	if err != nil {
		return nil, fmt.Errorf("approval authority: %w", err)
	}
	if config.Timeout <= 0 {
		config.Timeout = DefaultTimeout
	}
	return &Client{addresses: config.Addresses, timeout: config.Timeout, http: netsec.ClientFor(transport, attemptTimeout, nil)}, nil
}

// Authorize asks for the signer token of intent. It tries each authority until
// one answers or the time is up, so a restart is a pause and not a failure.
func (c *Client) Authorize(intent crypto.SignIntent) ([]byte, error) {
	body, err := json.Marshal(NewRequest(intent))
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), c.timeout)
	defer cancel()
	var last error
	start := int(c.preferred.Load())
	for attempt := 0; ; attempt++ {
		index := (start + attempt) % len(c.addresses)
		var answer Answer
		if last = c.call(ctx, http.MethodPost, c.addresses[index], decidePath, body, &answer); last == nil {
			c.preferred.Store(int32(index)) // #nosec G115 -- an index of a short list (CWE-190)
			if !answer.Approved || len(answer.Token) == 0 {
				return nil, fmt.Errorf("%w: %s", ErrRefused, answer.Reason)
			}
			return answer.Token, nil
		}
		if (attempt+1)%len(c.addresses) == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(retryPause):
			}
		}
		if ctx.Err() != nil {
			// Like an absent signer: queued work waits for it without spending its attempts.
			return nil, fmt.Errorf("%w within %s: %w: %w", ErrUnreachable, c.timeout, crypto.ErrSignerUnavailable, last)
		}
	}
}

func (c *Client) call(ctx context.Context, method, address, path string, body []byte, out any) error {
	ctx, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, "https://"+address+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		message, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return fmt.Errorf("%s answered %s: %s", address, response.Status, strings.TrimSpace(string(message)))
	}
	return json.NewDecoder(io.LimitReader(response.Body, 64<<10)).Decode(out)
}

// AddressStatus is one authority's answer to a status question.
type AddressStatus struct {
	Address string
	Status  Status
	Err     error
}

// Statuses asks every authority how it is.
func (c *Client) Statuses(ctx context.Context) []AddressStatus {
	out := make([]AddressStatus, len(c.addresses))
	for i, address := range c.addresses {
		out[i].Address = address
		out[i].Err = c.call(ctx, http.MethodGet, address, statusPath, nil, &out[i].Status)
	}
	return out
}

// Close drops the kept connections.
func (c *Client) Close() { c.http.CloseIdleConnections() }
