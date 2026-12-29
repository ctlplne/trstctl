// SPDX-License-Identifier: BUSL-1.1

package infratest

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"trstctl.com/trstctl/internal/crypto/trust"
)

// A device that inspects TLS on the way to a server holds the server's
// certificate and private key. InspectingProxy does what such a device does, so
// that a wrong key, chain or order shows as a broken connection.

// InspectionPair is a certificate chain and its key as a device holds them.
type InspectionPair struct {
	ChainPEM []byte
	KeyPEM   []byte
}

// InspectedSession is what the device would write about one connection.
type InspectedSession struct {
	At     time.Time
	Source string
	// Destination is the address that the client connected to.
	Destination string
	ServerName  string
	// Rule is empty when no rule matched and the bytes passed untouched.
	Rule        string
	Fingerprint string // SHA-256 of the server's certificate, hex
	Serial      string // its serial number, hex
	Error       string
}

// InspectingProxy passes connections on to Backend. Match says which
// certificates the matching rule holds; a server that presents none of them has
// its session ended.
type InspectingProxy struct {
	Backend string
	// Match binds logging to the same device as certificate selection.
	// A nil callback means the connection passes through uninspected.
	Match func() (rule string, pairs []InspectionPair, record func(InspectedSession))

	mu       sync.Mutex
	listener net.Listener
	wg       sync.WaitGroup
}

// Start listens on address and serves until Close. It returns the address.
func (p *InspectingProxy) Start(address string) (string, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.listener = listener
	p.mu.Unlock()
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.serve(conn)
			}()
		}
	}()
	return listener.Addr().String(), nil
}

// Close stops listening and waits for the sessions.
func (p *InspectingProxy) Close() {
	p.mu.Lock()
	if p.listener != nil {
		_ = p.listener.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *InspectingProxy) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rule, pairs, record := p.Match()
	if record == nil {
		upstream, err := net.DialTimeout("tcp", p.Backend, 5*time.Second)
		if err != nil {
			return
		}
		splice(conn, upstream)
		return
	}
	var upstream *tls.Conn
	session := InspectedSession{At: time.Now(), Source: conn.RemoteAddr().String(), Destination: conn.LocalAddr().String(), Rule: rule}
	client := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			session.ServerName = hello.ServerName
			chosen, server, err := p.dial(hello.ServerName, pairs, &session)
			if err != nil {
				return nil, err
			}
			upstream = server
			return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{chosen}}, nil
		},
	})
	err := client.Handshake()
	if err != nil && session.Error == "" {
		session.Error = "Client handshake failed"
	}
	record(session)
	if upstream == nil {
		return
	}
	if err != nil {
		_ = upstream.Close()
		return
	}
	splice(client, upstream)
}

// dial reaches the server and picks the pair whose certificate the server
// presented. The server is trusted only for the certificates the rule holds.
func (p *InspectingProxy) dial(serverName string, pairs []InspectionPair, session *InspectedSession) (tls.Certificate, *tls.Conn, error) {
	roots := x509.NewCertPool()
	var held []tls.Certificate
	for _, pair := range pairs {
		certificate, err := tls.X509KeyPair(pair.ChainPEM, pair.KeyPEM)
		if err != nil {
			continue
		}
		leaf, err := x509.ParseCertificate(certificate.Certificate[0])
		if err != nil {
			continue
		}
		roots.AddCert(leaf)
		held = append(held, certificate)
	}
	name := serverName
	if name == "" {
		name, _, _ = net.SplitHostPort(p.Backend)
	}
	dialer := trust.Dialer(&net.Dialer{Timeout: 5 * time.Second},
		&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name})
	conn, err := dialer.DialContext(context.Background(), "tcp", p.Backend)
	if err != nil {
		var verification *tls.CertificateVerificationError
		if errors.As(err, &verification) && len(verification.UnverifiedCertificates) > 0 {
			describe(session, verification.UnverifiedCertificates[0])
			session.Error = "Firewall and server certificate mismatch"
		} else {
			session.Error = "Server handshake failed"
		}
		return tls.Certificate{}, nil, errors.New(session.Error)
	}
	server, ok := conn.(*tls.Conn)
	if !ok {
		_ = conn.Close()
		return tls.Certificate{}, nil, errors.New("not a TLS connection")
	}
	leaf := server.ConnectionState().PeerCertificates[0]
	describe(session, leaf)
	for _, certificate := range held {
		if string(certificate.Certificate[0]) == string(leaf.Raw) {
			return certificate, server, nil
		}
	}
	_ = server.Close()
	session.Error = "Firewall and server certificate mismatch"
	return tls.Certificate{}, nil, errors.New(session.Error)
}

func describe(session *InspectedSession, leaf *x509.Certificate) {
	sum := sha256.Sum256(leaf.Raw)
	session.Fingerprint = hex.EncodeToString(sum[:])
	session.Serial = leaf.SerialNumber.Text(16)
}

func splice(a, b net.Conn) {
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(a, b)
		_ = a.Close()
		close(done)
	}()
	_, _ = io.Copy(b, a)
	_ = b.Close()
	<-done
}

// EchoServer is a TLS server that answers each line with the same line. Its
// certificate can be changed while it runs, as a web server's is on renewal.
type EchoServer struct {
	mu          sync.Mutex
	certificate tls.Certificate
	listener    net.Listener
}

// StartEchoServer listens on address with the given chain and key.
func StartEchoServer(address string, chainPEM, keyPEM []byte) (*EchoServer, error) {
	s := &EchoServer{}
	if err := s.SetCertificate(chainPEM, keyPEM); err != nil {
		return nil, err
	}
	listener, err := tls.Listen("tcp", address, &tls.Config{MinVersion: tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			current := s.certificate
			return &current, nil
		}})
	if err != nil {
		return nil, err
	}
	s.listener = listener
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				line, err := bufio.NewReader(conn).ReadBytes('\n')
				if err == nil {
					_, _ = conn.Write(line)
				}
			}()
		}
	}()
	return s, nil
}

// SetCertificate installs the chain and key that new connections get.
func (s *EchoServer) SetCertificate(chainPEM, keyPEM []byte) error {
	certificate, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certificate = certificate
	return nil
}

// Addr is where the server listens.
func (s *EchoServer) Addr() string { return s.listener.Addr().String() }

// Close stops the server.
func (s *EchoServer) Close() { _ = s.listener.Close() }

// EchoThrough connects as a client that trusts rootsPEM, sends a line and reads
// it back. It returns the SHA-256 fingerprint of the certificate it was shown and
// the address it connected from.
func EchoThrough(address, serverName string, rootsPEM []byte) (fingerprint, from string, err error) {
	roots := x509.NewCertPool()
	for rest := rootsPEM; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return "", "", err
		}
		roots.AddCert(cert)
	}
	dialer := trust.Dialer(&net.Dialer{Timeout: 5 * time.Second},
		&tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: serverName})
	dialed, err := dialer.DialContext(context.Background(), "tcp", address)
	if err != nil {
		return "", "", err
	}
	conn, ok := dialed.(*tls.Conn)
	if !ok {
		_ = dialed.Close()
		return "", "", errors.New("not a TLS connection")
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		return "", "", err
	}
	if line, err := bufio.NewReader(conn).ReadString('\n'); err != nil || line != "hello\n" {
		return "", "", errors.New("the line did not come back")
	}
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), conn.LocalAddr().String(), nil
}
