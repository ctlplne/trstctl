// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/dkim"
	"trstctl.com/trstctl/internal/netsec"
	"trstctl.com/trstctl/internal/observ"
	"trstctl.com/trstctl/internal/protocols/acme"
	"trstctl.com/trstctl/internal/spf"
)

// The RFC 8823 reply intake (P15): an SMTP receiver for the ACME challenge
// address only, to which the operator's mail system routes replies. Each
// message is parsed as an RFC 8823 reply, its DKIM signature is verified for
// its From domain (d= equal to it), and it goes to the ACME server, which
// matches it to a pending challenge by mailbox and token-part1 digest. A reply
// that fails a step is refused with a 5xx code naming the reason, so the
// sender's mail system bounces it to the user. It never relays, takes one
// recipient, bounds message size, sessions and commands, holds each source to
// a few sessions and a budget of replies a minute (P15-L8), and offers
// STARTTLS when the control plane has a TLS certificate. Any replica's intake
// matches a reply, whichever replica created the order (P15-L1).

const (
	acmeEmailIntakeMaxSessions    = 128
	acmeEmailIntakeSessionTimeout = 2 * time.Minute
	// The first command must arrive within 15s of the greeting and each later
	// read within 30s, always under the session ceiling (C0481).
	acmeEmailIntakeFirstCommandTimeout = 15 * time.Second
	acmeEmailIntakeIdleTimeout         = 30 * time.Second
	acmeEmailIntakeMaxCommands         = 64
	acmeEmailIntakeMaxLine             = 1024
	acmeEmailRefusedEventsPerMinute    = 120
)

// acmeEmailIntake is the configured reply intake.
type acmeEmailIntake struct {
	addr     string
	host     string
	from     string
	verifier dkim.Verifier
	// spf checks a reply's envelope sender against the delivering address,
	// and requireSPF refuses a reply it does not pass (P15-L6).
	spf                spf.Checker
	requireSPF         bool
	relayNetworks      []*net.IPNet
	unretainedRefusals *observ.CounterVec
	// limits holds each source to its sessions and replies (P15-L8).
	limits *acmeIntakeSources
}

// smtpEnvelope is what a session learned before DATA: who delivered the
// reply, the name it greeted with and its MAIL FROM.
type smtpEnvelope struct {
	ip       net.IP
	helo     string
	mailFrom string
}

func newACMEEmailIntake(cfg config.ACMEEmail) *acmeEmailIntake {
	addr := strings.TrimSpace(cfg.SMTPListen)
	from, err := acme.NormalizeEmailIdentifier(strings.TrimSpace(cfg.From))
	if addr == "" || err != nil {
		return nil
	}
	var relayNetworks []*net.IPNet
	for _, cidr := range cfg.IntakeRelayCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil
		}
		relayNetworks = append(relayNetworks, network)
	}
	return &acmeEmailIntake{
		addr: addr, host: from[strings.LastIndexByte(from, '@')+1:], from: from,
		verifier:      dkim.Verifier{Lookup: netsec.ExactResolver{}.LookupTXT, Pinned: cfg.DKIMKeys},
		spf:           spf.Checker{Resolver: netsec.ExactResolver{}, Pinned: cfg.SPFRecords},
		requireSPF:    cfg.RequireSPF,
		relayNetworks: relayNetworks,
		limits:        newACMEIntakeSources(cfg.IntakeSessionsPerSource, cfg.IntakeRepliesPerMinute),
	}
}

func (i *acmeEmailIntake) relayAllowed(ip net.IP) bool {
	if len(i.relayNetworks) == 0 {
		return true
	}
	for _, network := range i.relayNetworks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ACMEEmailIntakeAddr is the reply intake's listen address, or "" when it is
// not configured or ACME email challenges are not served.
func (s *Server) ACMEEmailIntakeAddr() string {
	if s == nil || s.acmeEmailIntake == nil || s.protocols == nil || s.protocols.acme == nil {
		return ""
	}
	return s.acmeEmailIntake.addr
}

// RunACMEEmailIntake serves the reply intake until ctx ends.
func (s *Server) RunACMEEmailIntake(ctx context.Context) {
	addr := s.ACMEEmailIntakeAddr()
	if addr == "" {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.logger.Error("ACME email reply intake listen failed", "addr", addr, "error", err.Error())
		return
	}
	var tlsCert *mtls.ServerCert
	if s.serverTLS.Mode != config.TLSDisabled {
		if tlsCert, err = controlPlaneServerCert(s.serverTLS); err != nil {
			s.logger.Warn("ACME email reply intake runs without STARTTLS: the server certificate is unavailable", "error", err.Error())
			tlsCert = nil
		}
	}
	s.serveACMEEmailIntake(ctx, ln, tlsCert)
}

func (s *Server) serveACMEEmailIntake(ctx context.Context, ln net.Listener, tlsCert *mtls.ServerCert) {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	slots := make(chan struct{}, acmeEmailIntakeMaxSessions)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				s.acmeEmailIntakeSession(ctx, conn, tlsCert)
			}()
		default:
			_, _ = conn.Write([]byte("421 4.3.2 too many sessions, try again later\r\n"))
			_ = conn.Close()
		}
	}
}

// acmeEmailIntakeSession runs one SMTP session (RFC 5321) for replies.
func (s *Server) acmeEmailIntakeSession(ctx context.Context, conn net.Conn, tlsCert *mtls.ServerCert) {
	defer func() { _ = conn.Close() }()
	hard := time.Now().Add(acmeEmailIntakeSessionTimeout)
	_ = conn.SetDeadline(hard)
	// C0481: a silent peer holds a session slot for the greeting/command idle
	// window, not the whole session ceiling.
	conn = &idleReadConn{Conn: conn, hard: hard, idle: acmeEmailIntakeFirstCommandTimeout}
	intake := s.acmeEmailIntake
	r, w := bufio.NewReader(conn), bufio.NewWriter(conn)
	reply := func(lines ...string) {
		for _, line := range lines {
			_, _ = w.WriteString(line + "\r\n")
		}
		_ = w.Flush()
	}
	envelope := smtpEnvelope{}
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		envelope.ip = tcp.IP
	}
	if !intake.relayAllowed(envelope.ip) {
		reply("421 4.7.0 delivering relay is not configured")
		return
	}
	allowlisted := len(intake.relayNetworks) > 0
	open := intake.limits.open
	if allowlisted {
		open = intake.limits.openRelay
	}
	release, admitted := open(envelope.ip)
	if !admitted {
		reply("421 4.7.0 too many sessions from your address, try again later")
		return
	}
	defer release()
	reply("220 " + intake.host + " ESMTP trstctl ACME reply intake")
	recipient, secured := false, false
	for range acmeEmailIntakeMaxCommands {
		line, err := readSMTPLine(r)
		if err != nil {
			return
		}
		verb, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			envelope.helo = strings.TrimSpace(arg)
			lines := []string{"250-" + intake.host, fmt.Sprintf("250-SIZE %d", acme.MaxEmailReplyBytes)}
			if tlsCert != nil && !secured {
				lines = append(lines, "250-STARTTLS")
			}
			// P15-L4: a reply from a mailbox with a non-ASCII local part comes
			// with SMTPUTF8 (RFC 6531) and UTF-8 header fields (RFC 6532).
			reply(append(lines, "250-SMTPUTF8", "250 8BITMIME")...)
		case "HELO":
			envelope.helo = strings.TrimSpace(arg)
			reply("250 " + intake.host)
		case "STARTTLS":
			if tlsCert == nil || secured {
				reply("454 4.7.0 TLS not available")
				continue
			}
			reply("220 2.0.0 ready to start TLS")
			conn = tlsCert.ServerConn(conn)
			r, w, recipient, secured = bufio.NewReader(conn), bufio.NewWriter(conn), false, true
		case "MAIL":
			recipient = false
			envelope.mailFrom = smtpReversePath(arg)
			reply("250 2.1.0 ok")
		case "RCPT":
			if smtpPathAddress(arg) != intake.from {
				reply("550 5.1.1 this server takes replies for " + intake.from + " only")
				continue
			}
			recipient = true
			reply("250 2.1.5 ok")
		case "DATA":
			if !recipient {
				reply("503 5.5.1 RCPT first")
				continue
			}
			take := intake.limits.take
			if allowlisted {
				take = intake.limits.takeRelay
			}
			if !take(envelope.ip) {
				reply("451 4.7.1 too many replies from your address, try again later")
				continue
			}
			reply("354 end with <CRLF>.<CRLF>")
			msg, tooBig, err := readSMTPData(r, acme.MaxEmailReplyBytes)
			if err != nil {
				return
			}
			recipient = false
			if tooBig {
				reply(fmt.Sprintf("552 5.3.4 a reply is at most %d bytes", acme.MaxEmailReplyBytes))
				continue
			}
			reply(s.acceptACMEEmailReply(ctx, msg, envelope))
		case "RSET":
			recipient = false
			reply("250 2.0.0 ok")
		case "NOOP":
			reply("250 2.0.0 ok")
		case "QUIT":
			reply("221 2.0.0 bye")
			return
		default:
			reply("502 5.5.2 command not implemented")
		}
	}
	reply("421 4.7.0 too many commands")
}

// acmeEmailReplyCheckTimeout bounds the sender-authentication work on one reply.
var acmeEmailReplyCheckTimeout = 20 * time.Second

// acceptACMEEmailReply checks one received message and answers it with an
// SMTP reply line.
func (s *Server) acceptACMEEmailReply(ctx context.Context, msg []byte, envelope smtpEnvelope) string {
	// N0260: SPF and DKIM lookups go to DNS zones the sender controls. One bound
	// for the whole reply (RFC 7208 section 4.6.4 suggests 20 seconds) keeps a
	// slow zone from holding an intake slot past it.
	checkCtx, cancel := context.WithTimeout(ctx, acmeEmailReplyCheckTimeout)
	defer cancel()
	// C0462: DKIM splits fields on CRLF and the reply parser on LF. A message
	// with a bare LF or CR is read as two different messages by the two, so it
	// is refused before either runs.
	if hasBareLineEnd(msg) {
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedMalformed, "", "")
		return "550 5.6.0 not an RFC 8823 reply: bare CR or LF line ends"
	}
	parsed, err := acme.ParseEmailReply(msg)
	if err != nil {
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedMalformed, "", "")
		return "550 5.6.0 not an RFC 8823 reply: " + strings.TrimPrefix(err.Error(), "acme: ")
	}
	domain := strings.ToLower(parsed.From[strings.LastIndexByte(parsed.From, '@')+1:])
	if s.acmeEmailIntake.requireSPF {
		// P15-L6: SPF for the envelope sender and the delivering address, with
		// the enhanced status codes of RFC 7372.
		result, reason := s.acmeEmailIntake.spf.Check(checkCtx, envelope.ip, envelope.mailFrom, envelope.helo)
		switch result {
		case spf.Pass:
		case spf.TempError:
			s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedSPF, domain, "")
			return "451 4.7.24 SPF could not be checked: " + reason
		case spf.PermError:
			s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedSPF, domain, "")
			return "550 5.7.24 SPF validation error: " + reason
		default:
			s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedSPF, domain, "")
			return "550 5.7.23 SPF validation failed (" + string(result) + ")"
		}
	}
	if err := s.acmeEmailIntake.verifier.VerifyDomain(checkCtx, msg, domain); err != nil {
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedDKIM, domain, "")
		return "550 5.7.20 no valid DKIM signature from " + domain
	}
	challengeID, err := s.protocols.acme.AcceptEmailReply(ctx, acme.EmailReply(parsed))
	switch {
	case err == nil:
		return "250 2.0.0 reply accepted"
	case errors.Is(err, acme.ErrEmailReplyUnmatched):
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedUnmatched, domain, "")
		return "550 5.7.1 no pending ACME challenge for this mailbox and token"
	case errors.Is(err, acme.ErrEmailReplyWrongResponse):
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedWrongResponse, domain, challengeID)
		return "550 5.7.1 the response does not match; the challenge is now invalid"
	default:
		s.refuseACMEEmailReply(ctx, acme.EmailReplyRefusedError, domain, "")
		return "451 4.3.0 the reply could not be processed; try again later"
	}
}

// refuseACMEEmailReply retains bounded per-reply evidence after DKIM validation.
// Other refusals advance a fixed-label metric without growing tenant history.
func (s *Server) refuseACMEEmailReply(ctx context.Context, outcome, domain, challengeID string) {
	if outcome == acme.EmailReplyRefusedUnmatched || outcome == acme.EmailReplyRefusedWrongResponse {
		if s.store != nil && s.protocols != nil && s.protocols.acme != nil {
			allowed, _, budgetErr := s.store.RateLimitTake(ctx, s.protocols.acmeTenant,
				"acme:email-refused", acmeEmailRefusedEventsPerMinute, acmeEmailRefusedEventsPerMinute/60)
			if budgetErr == nil && allowed {
				s.protocols.acme.RecordEmailReplyRefused(ctx, outcome, domain, challengeID)
				return
			}
		}
	}
	if s.acmeEmailIntake.unretainedRefusals != nil {
		s.acmeEmailIntake.unretainedRefusals.WithLabelValues(outcome).Inc()
	}
}

// readSMTPLine reads one command line, without its CRLF.
func readSMTPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	if len(line) > acmeEmailIntakeMaxLine {
		return "", errors.New("smtp: command line too long")
	}
	return strings.TrimRight(string(line), "\r\n"), nil
}

// readSMTPData reads a DATA body to its "." line, undoing dot-stuffing and
// keeping CRLF line ends (DKIM signs them). Past max bytes it keeps reading
// to the end and reports tooBig.
func readSMTPData(r *bufio.Reader, max int) ([]byte, bool, error) {
	var msg []byte
	tooBig := false
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			tooBig = true
			continue
		}
		if err != nil {
			return nil, false, err
		}
		if string(line) == ".\r\n" {
			return msg, tooBig, nil
		}
		if len(line) > 1 && line[0] == '.' {
			line = line[1:]
		}
		if len(msg)+len(line) > max {
			tooBig = true
			continue
		}
		msg = append(msg, line...)
	}
}

// smtpPathAddress is the normalized address in a MAIL/RCPT argument
// ("TO:<a@b>" or "FROM:<a@b> SIZE=10").
// smtpReversePath is a MAIL command's reverse-path as written ("" for the
// null sender <>).
func smtpReversePath(arg string) string {
	_, rest, ok := strings.Cut(arg, "<")
	if !ok {
		return ""
	}
	address, _, _ := strings.Cut(rest, ">")
	return strings.TrimSpace(address)
}

func smtpPathAddress(arg string) string {
	_, rest, ok := strings.Cut(arg, "<")
	if !ok {
		return ""
	}
	address, _, ok := strings.Cut(rest, ">")
	if !ok {
		return ""
	}
	normalized, err := acme.NormalizeEmailIdentifier(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	return normalized
}

// hasBareLineEnd reports a CR not followed by LF or an LF not preceded by CR.
func hasBareLineEnd(msg []byte) bool {
	for i, c := range msg {
		switch c {
		case '\n':
			if i == 0 || msg[i-1] != '\r' {
				return true
			}
		case '\r':
			if i+1 >= len(msg) || msg[i+1] != '\n' {
				return true
			}
		}
	}
	return false
}

// idleReadConn refreshes a short read deadline before every read, never past
// the session's hard deadline.
type idleReadConn struct {
	net.Conn
	hard time.Time
	idle time.Duration
	read bool
}

func (c *idleReadConn) Read(p []byte) (int, error) {
	d := time.Now().Add(c.idle)
	if d.After(c.hard) {
		d = c.hard
	}
	_ = c.SetReadDeadline(d)
	if !c.read {
		c.read, c.idle = true, acmeEmailIntakeIdleTimeout
	}
	return c.Conn.Read(p)
}
