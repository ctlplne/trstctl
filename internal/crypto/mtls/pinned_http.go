// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// PinnedListener wraps ln so that every connection is TLS 1.3 in which both ends
// prove a pinned key: the server presents cfg's certificate and accepts only the
// client whose certificate cfg anchors and pins.
func PinnedListener(ln net.Listener, cfg SignerPeerConfig) (net.Listener, error) {
	cert, pool, pin, err := cfg.load()
	if err != nil {
		return nil, err
	}
	config := serverTLSConfigPinned(cert, pool, &pin)
	config.NextProtos = []string{"http/1.1"}
	return tls.NewListener(ln, config), nil
}

// PinnedHTTPTransport dials a server over TLS 1.3, presenting cfg's client
// certificate and accepting only the pinned server key. It keeps connections
// open between requests.
func PinnedHTTPTransport(cfg SignerPeerConfig, serverName string) (*http.Transport, error) {
	if strings.TrimSpace(serverName) == "" {
		return nil, errors.New("mtls: the server name to verify is required")
	}
	cert, pool, pin, err := cfg.load()
	if err != nil {
		return nil, err
	}
	return &http.Transport{
		TLSClientConfig:     clientTLSConfig(StaticSource(cert), pool, serverName, &pin),
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		MaxConnsPerHost:     32,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}, nil
}

func (c SignerPeerConfig) load() (tls.Certificate, *x509.CertPool, Pin, error) {
	if err := c.validate(); err != nil {
		return tls.Certificate{}, nil, Pin{}, err
	}
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return tls.Certificate{}, nil, Pin{}, fmt.Errorf("mtls: load certificate: %w", err)
	}
	pool, err := loadCAPool(c.PeerCAFile)
	if err != nil {
		return tls.Certificate{}, nil, Pin{}, err
	}
	pin, err := ParsePin(c.PeerPinHex)
	if err != nil {
		return tls.Certificate{}, nil, Pin{}, err
	}
	return cert, pool, pin, nil
}
