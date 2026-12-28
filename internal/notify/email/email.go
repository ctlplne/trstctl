// SPDX-License-Identifier: BUSL-1.1

// Package email is the email (SMTP) notification channel (S10.8), built from the same
// notification template as every other channel: it implements notify.Notifier and
// self-validates against the notify.Conform harness (the notification analog of the
// connector SDK, S5.5). It delivers an Alert as an RFC 5322 message sent to a fixed
// recipient list through an SMTP relay.
//
// SMTP is not HTTP, so the outbound seam is a Sender (deliver a message to recipients)
// rather than the HTTPDoer the chat/webhook channels use: production dials the relay and
// drives the SMTP exchange itself (smtp_session.go; net/smtp's command wire, without its
// client, so the PLAIN password is written from a buffer that is wiped, P15-L5).
// Rendering tests inject a fake Sender; transport tests use loopback sockets
// to verify delivery and cancellation. This is the same least-privilege seam pattern the connector
// SDK and the other channels follow: the channel does exactly one thing — render and send
// one message.
//
// The SMTP password (when PLAIN auth is configured) is a secret: it is held opaquely,
// never logged, and never written into error text (AN-8 lineage — the same rule the Teams
// channel follows for its webhook URL and PagerDuty for its routing key). The exchange's
// errors describe the protocol and do not echo the password, so they are wrapped without
// further sanitization; the password is held by the sender's credentials and nowhere else.
//
// STARTTLS configuration comes from internal/crypto/mtls; this package imports no
// crypto/* (AN-3). When the channel is driven from
// the notification dispatcher, the outbox provides at-least-once delivery (AN-6) and
// Notify is safe to call more than once for the same alert (re-sending a notification mail
// is acceptable), and never panics on a sparse alert. Subjects name the condition
// and affected subject; the complete formatted alert remains in the UTF-8 body.
package email

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/notify"
	"trstctl.com/trstctl/internal/store"
)

// Channel satisfies the notification template.
var _ notify.Notifier = (*Channel)(nil)
var _ notify.DeliveryNotifier = (*Channel)(nil)

// Sender is the minimal outbound seam: deliver a fully-rendered RFC 5322 message from
// from to the recipients in to. Production uses a net/smtp-backed sender; tests inject a
// fake that captures the call, so no live SMTP server is required.
type Sender interface {
	Send(ctx context.Context, from string, to []string, msg []byte) error
}

// Channel delivers alerts as email through an SMTP relay. The recipient list and sender
// address are fixed at construction; the message is rendered per alert. Any SMTP password
// lives only inside the Sender and is never held or logged here (AN-8).
type Channel struct {
	from   string
	to     []string
	sender Sender
	// named sends an alert addressed to one person (A258-L2) to that
	// person's own address instead of the recipient list.
	named bool
	// domains, when set, limits named recipients to these mail domains
	// (lowercase, no leading @) (N0256).
	domains map[string]struct{}
	// namedLimit bounds the named notices one tenant can have sent in
	// namedWindow (N0256); namedSent holds each tenant's recent deliveries.
	namedLimit  int
	namedWindow time.Duration
	namedMu     sync.Mutex
	namedSent   map[string]map[string]time.Time
	now         func() time.Time
}

// DefaultNamedNoticesPerHour is how many named notices one tenant can have
// sent through the channel in an hour. An emergency notifies at most fifty
// approvers, so the default leaves room for several.
const DefaultNamedNoticesPerHour = 200

// Option configures a Channel.
type Option func(*Channel)

// WithSender injects the outbound Sender. Tests pass a fake that captures the message;
// production omits this and gets the default net/smtp sender bound to the relay address.
func WithSender(s Sender) Option {
	return func(c *Channel) { c.sender = s }
}

// WithAuth configures SMTP PLAIN authentication on the default sender. The
// password is stored only inside the sender's auth value and is never logged or surfaced
// in errors (AN-8). It has no effect once WithSender has replaced the default sender (a
// fake sender does not authenticate), so the order of options does not matter in tests.
func WithAuth(username, password string) Option {
	return func(c *Channel) {
		if rs, ok := c.sender.(*realSender); ok {
			rs.plain = &plainCredentials{username: username, password: []byte(password)}
		}
	}
}

// WithRequireTLS makes the default sender refuse a relay that does not offer
// STARTTLS, unless the relay is on the loopback interface. An operator who must
// use a plaintext relay on a trusted network leaves the option off.
func WithRequireTLS() Option {
	return func(c *Channel) {
		if rs, ok := c.sender.(*realSender); ok {
			rs.requireTLS = !isLocalhost(hostOf(rs.addr))
		}
	}
}

// RequireTLS applies the same rule to a sender built by NewRelaySender.
func RequireTLS(s Sender) Sender {
	if rs, ok := s.(*realSender); ok {
		rs.requireTLS = !isLocalhost(hostOf(rs.addr))
	}
	return s
}

// WithNamedRecipients lets the channel address one person (A258-L2): an alert
// with a Recipient is sent to that recipient's own address alone; every other
// alert still goes to the recipient list. The operator opts in, because the
// address comes from the tenant's member records.
func WithNamedRecipients() Option {
	return func(c *Channel) { c.named = true }
}

// WithNamedRecipientDomains limits named recipients to addresses in the given
// mail domains (N0256). A named notice to an address in any other domain is
// refused and nothing is sent, so member records a tenant writes cannot aim
// the operator's relay at arbitrary addresses. An empty list leaves every
// address allowed.
func WithNamedRecipientDomains(domains []string) Option {
	return func(c *Channel) {
		for _, d := range domains {
			d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
			if d == "" {
				continue
			}
			if c.domains == nil {
				c.domains = map[string]struct{}{}
			}
			c.domains[d] = struct{}{}
		}
	}
}

// WithNamedRecipientRate sets how many named notices one tenant can have sent
// in an hour (N0256); the default is DefaultNamedNoticesPerHour. A notice past
// the limit is refused and stays with its caller to retry, so a tenant cannot
// turn the operator's relay into a bulk sender.
func WithNamedRecipientRate(perHour int) Option {
	return func(c *Channel) {
		if perHour > 0 {
			c.namedLimit = perHour
		}
	}
}

// admitNamed counts one named delivery against its tenant's hourly limit. A
// retry of a delivery already counted is admitted again without a new count.
func (c *Channel) admitNamed(tenantID, deliveryID string) bool {
	c.namedMu.Lock()
	defer c.namedMu.Unlock()
	now := c.now()
	if c.namedSent == nil {
		c.namedSent = map[string]map[string]time.Time{}
	}
	sent := c.namedSent[tenantID]
	for id, at := range sent {
		if now.Sub(at) >= c.namedWindow {
			delete(sent, id)
		}
	}
	if _, ok := sent[deliveryID]; ok {
		return true
	}
	if len(sent) >= c.namedLimit {
		return false
	}
	if sent == nil {
		sent = map[string]time.Time{}
		c.namedSent[tenantID] = sent
	}
	sent[deliveryID] = now
	return true
}

// AddressesRecipients reports whether the channel sends an alert addressed to
// one person to that person (notify.RecipientChannel).
func (c *Channel) AddressesRecipients() bool { return c.named }

// AcceptsNamedAddress checks eligibility without consuming a delivery slot.
// NotifyDelivery enforces the same rules again before contacting the relay.
func (c *Channel) AcceptsNamedAddress(email string) bool {
	address, err := namedAddress(&notify.AlertRecipient{Email: email})
	return c.named && err == nil && c.allowedNamedDomain(address)
}

// withOwner adds the owner's addresses to the list, when this channel addresses people and
// their domain is allowed.
func (c *Channel) withOwner(list, owner []string) []string {
	out := append([]string(nil), list...)
	for _, address := range owner {
		listed := slices.ContainsFunc(out, func(one string) bool { return strings.EqualFold(one, address) })
		if !listed && c.AcceptsNamedAddress(address) {
			out = append(out, address)
		}
	}
	return out
}

// namedAddress is a recipient's address as an SMTP envelope recipient: a bare
// addr-spec of printable ASCII, no display name, at most 254 characters, so
// nothing a member record carries can reach the SMTP exchange as a command.
func namedAddress(recipient *notify.AlertRecipient) (string, error) {
	address := recipient.Email
	if address == "" || len(address) > 254 {
		return "", fmt.Errorf("email: the named recipient has no usable address")
	}
	for _, r := range address {
		if r <= ' ' || r > '~' || r == '<' || r == '>' || r == ',' || r == '"' || r == '\\' {
			return "", fmt.Errorf("email: the named recipient's address is not a plain address")
		}
	}
	parsed, err := mail.ParseAddress(address)
	if err != nil || parsed.Name != "" || parsed.Address != address || strings.Count(address, "@") != 1 {
		return "", fmt.Errorf("email: the named recipient's address is not a plain address")
	}
	return address, nil
}

// allowedNamedDomain reports whether address is in the operator's recipient
// domain list; with no list every address is allowed.
func (c *Channel) allowedNamedDomain(address string) bool {
	if len(c.domains) == 0 {
		return true
	}
	_, host, _ := strings.Cut(address, "@")
	_, ok := c.domains[strings.ToLower(host)]
	return ok
}

// New returns an email channel that sends from from to the recipients in to through the
// SMTP relay at addr (host:port). By default it dials addr itself; pass
// WithSender to inject a fake (tests) and WithAuth to enable PLAIN authentication.
func New(addr, from string, to []string, opts ...Option) *Channel {
	c := &Channel{
		from:       from,
		to:         append([]string(nil), to...),
		sender:     &realSender{addr: addr, from: from},
		namedLimit: DefaultNamedNoticesPerHour, namedWindow: time.Hour, now: time.Now,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// Name identifies the channel.
func (c *Channel) Name() string { return "email" }

func (c *Channel) TestDestination() (notify.TestDestination, error) {
	addr := ""
	if relay, ok := c.sender.(*realSender); ok {
		addr = relay.addr
	}
	return notify.IdentifyTestDestination(nil, append([]string{addr, c.from}, c.to...)...), nil
}

// Notify supports direct/compatibility callers without an outbox envelope. Its
// Message-ID derives from the entire alert and configured sender/recipients.
// Identical direct alerts are indistinguishable; the served dispatcher uses
// NotifyDelivery to distinguish separate commands with identical alert text.
func (c *Channel) Notify(ctx context.Context, alert notify.Alert) error {
	payload, err := json.Marshal(alert)
	if err != nil {
		return fmt.Errorf("email: encode alert: %w", err)
	}
	digest := crypto.SHA256Hex(payload)
	return c.NotifyDelivery(ctx, alert, notify.NotificationDeliveryReceipt{
		ID: "notification.direct:" + digest, PayloadDigest: digest,
	})
}

// NotifyDelivery uses the trusted tenant/command/channel receipt identity and
// payload digest, never the physical outbox row or attempt number. A lost SMTP
// acknowledgment may cause another copy, but retries retain the Message-ID.
// Date describes rendering time, not event time or proof of receiver acceptance.
func (c *Channel) NotifyDelivery(ctx context.Context, alert notify.Alert, delivery notify.NotificationDeliveryReceipt) error {
	if delivery.ID == "" || delivery.PayloadDigest == "" {
		return fmt.Errorf("email: missing delivery binding")
	}
	to := c.to
	if alert.Recipient != nil {
		if !c.named {
			return fmt.Errorf("email: this channel does not address named recipients")
		}
		address, err := namedAddress(alert.Recipient)
		if err != nil {
			return err
		}
		if !c.allowedNamedDomain(address) {
			return fmt.Errorf("email: the named recipient's domain is not in the configured recipient domains")
		}
		if !c.admitNamed(alert.TenantID, delivery.ID) {
			return fmt.Errorf("email: this tenant has reached the hourly limit on named notices; retry later")
		}
		to = []string{address}
	} else {
		to = c.withOwner(to, alert.OwnerAddresses)
	}
	binding, err := json.Marshal(struct {
		Version, Delivery, Payload, From string
		To                               []string
	}{"trstctl.email.v1", delivery.ID, delivery.PayloadDigest, c.from, to})
	if err != nil {
		return fmt.Errorf("email: encode delivery binding: %w", err)
	}
	// The reserved domain is an identifier namespace, not a delivery address.
	messageID := "<" + crypto.SHA256Base64URL(binding) + "@trstctl.invalid>"
	// Approvals, role requests, provider notices and owner records end with their own
	// link below; every other message carries the one the alert has.
	text := alert
	if path, _ := consolePath(alert.Kind); path != "" || alert.Kind == notify.KindApprovalRequest && alert.RequestBinding != "" {
		text.Link = ""
	}
	body := notify.FormatMessage(text) + expiryReview(alert, delivery)
	// A shared SMTP receiver is not an authenticated reviewer. Include
	// only a same-console path, never an approval token or a guessed host.
	if alert.Kind == notify.KindApprovalRequest && alert.TenantID != "" && alert.RequestBinding != "" {
		if raw, ok := strings.CutPrefix(alert.OperationID, "approval-"); ok {
			if id, err := uuid.Parse(raw); err == nil && id != uuid.Nil && id.String() == raw {
				body += "\n\nCheck the action, target and current decision before responding.\n" +
					consoleLink(alert.LinkBase, "/approvals?request="+raw, "Approvals", "this request")
			}
		}
	}
	if path, page := consolePath(alert.Kind); path != "" {
		body += "\n\n" + consoleLink(alert.LinkBase, path, page, "this message")
	}
	if alert.PoweredBy != "" {
		// MSP-1: a white-labeled tenant's email carries the line in its header,
		// ahead of the message.
		body = alert.PoweredBy + "\n\n" + body
	}
	msg, err := buildMessage(c.from, to, messageSubject(alert), body, messageID, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("email: render alert: %w", err)
	}
	if err := c.sender.Send(ctx, c.from, to, msg); err != nil {
		// net/smtp's error text describes the SMTP exchange and does not contain the
		// auth password, so it is wrapped as-is; the password is never part of it (AN-8).
		return fmt.Errorf("email: send alert: %w", err)
	}
	return nil
}

// headerSafe strips CR and LF from a header value so alert-derived text (subject,
// addresses) cannot smuggle additional headers into the message (header injection).
func headerSafe(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// hostOf returns the host portion of a host:port relay address, used as the PLAIN auth
// host. If addr has no port it is returned unchanged. SplitHostPort also removes
// IPv6 brackets before the hostname is handed to SMTP authentication and TLS.
func hostOf(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// realSender is the production Sender: it dials the relay at addr and drives the
// SMTP exchange (smtp_session.go). When plain is set the message is sent with SMTP
// PLAIN authentication; the credentials are never logged (AN-8).
type realSender struct {
	addr  string
	from  string
	plain *plainCredentials // nil unless WithAuth or a relay password set it (AN-8)
	// requireTLS refuses to send unless the relay offers STARTTLS, so an
	// on-path attacker cannot strip it from the cleartext EHLO reply and read
	// the message (N0209).
	requireTLS bool
}

// plainCredentials are SMTP PLAIN credentials; the password stays bytes.
type plainCredentials struct {
	username string
	password []byte
}

// Send bounds the whole SMTP exchange, including greeting, STARTTLS, auth, DATA
// and QUIT. Cancellation closes the socket so a stalled relay cannot pin a
// notification worker. The dispatcher's shorter deadline takes precedence.
func (s *realSender) Send(ctx context.Context, from string, to []string, msg []byte) (err error) {
	// Outcome rule: a failure settles the delivery when the message body was
	// never sent (nothing can have been accepted before the DATA payload is
	// written), or when the relay answered with an SMTP reply code. A drop,
	// reset or timeout after the body started stays uncertain: the relay may
	// have queued the message.
	var live *smtpSession
	defer func() {
		if err != nil {
			err = &relayError{err: err, target: s.addr}
		}
	}()
	defer func() {
		var reply *textproto.Error
		if err != nil && (live == nil || !live.bodyStarted || errors.As(err, &reply)) {
			err = notify.Settled(err)
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	defer func() {
		if err != nil && ctx.Err() != nil {
			err = ctx.Err()
		} else if err != nil && !time.Now().Before(deadline) {
			// The socket deadline can fire just before the context timer runs.
			// Preserve one cancellation result regardless of timer ordering.
			err = context.DeadlineExceeded
		}
	}()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return classedDialError(err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	session, err := newSMTPSession(conn, hostOf(s.addr))
	if err != nil {
		return err
	}
	live = session
	defer func() { _ = session.close() }()
	if err := session.hello(); err != nil {
		return err
	}
	if session.extension("STARTTLS") {
		if err := session.startTLS(); err != nil {
			return classed(store.NotificationMailTLSRefused, err)
		}
	} else if s.requireTLS {
		return classed(store.NotificationMailTLSRefused, errors.New("SMTP relay does not offer STARTTLS and plaintext relay is not allowed"))
	}
	if s.plain != nil {
		if !session.extension("AUTH") {
			return classed(store.NotificationMailSignInRefused, fmt.Errorf("SMTP relay does not support AUTH"))
		}
		if err := session.authPlain(s.plain.username, s.plain.password); err != nil {
			return classed(store.NotificationMailSignInRefused, err)
		}
	}
	// RFC 6531: an address with non-ASCII characters goes only to a relay that
	// takes SMTPUTF8 (P15-L4); sending it to one that does not would have the
	// relay refuse or mangle it.
	if !session.extension("SMTPUTF8") {
		for _, address := range append([]string{from}, to...) {
			for i := 0; i < len(address); i++ {
				if address[i] >= 0x80 {
					return fmt.Errorf("SMTP relay does not support SMTPUTF8, which the internationalized address needs")
				}
			}
		}
	}
	if err := session.mail(from); err != nil {
		return classedReply(store.NotificationMailRefused, err)
	}
	for _, recipient := range to {
		if err := session.rcpt(recipient); err != nil {
			return classedReply(store.NotificationMailRecipientRefused, err)
		}
	}
	if err := session.data(msg); err != nil {
		return classedReply(store.NotificationMailRefused, err)
	}
	return session.quit()
}

// relayError names the relay the installation tried to reach and, when the relay
// answered with a reply code, that code. Neither is secret: the address is the
// operator's own setting and the reply text is never kept.
type relayError struct {
	err    error
	target string
}

func (e *relayError) Error() string          { return e.err.Error() }
func (e *relayError) Unwrap() error          { return e.err }
func (e *relayError) DeliveryTarget() string { return e.target }

func (e *relayError) DeliveryDetail() string {
	var reply *textproto.Error
	if errors.As(e.err, &reply) {
		return fmt.Sprintf("SMTP %d", reply.Code)
	}
	return ""
}

// classedError carries one closed delivery class. The class is the only part
// that is stored; the wrapped cause stays in memory for the log.
type classedError struct {
	class string
	err   error
}

func (e *classedError) Error() string             { return e.err.Error() }
func (e *classedError) Unwrap() error             { return e.err }
func (e *classedError) SafeDeliveryClass() string { return e.class }

func classed(class string, err error) error { return &classedError{class: class, err: err} }

// classedReply classes an error only when the relay answered with a reply code, so a
// dropped connection stays unclassified and uncertain.
func classedReply(class string, err error) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		return classed(class, err)
	}
	return err
}

// classedDialError tells a name that does not resolve from an address that does not answer.
func classedDialError(err error) error {
	var wait net.Error
	if errors.As(err, &wait) && wait.Timeout() {
		return err
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return classed(store.NotificationMailNameNotFound, err)
	}
	return classed(store.NotificationMailUnreachable, err)
}

// consolePath is the console page where the reader of an ownership mail acts on it.
func consolePath(kind string) (path, page string) {
	switch kind {
	case notify.KindOwnershipRoleRequest:
		return "/notifications", "Notifications"
	case notify.KindProviderAccess:
		return "/", "Home"
	case notify.KindAccessReviewWaiting:
		return "/access/campaigns", "Recurring access reviews"
	case notify.KindCaseHoldEnded:
		return "/access/cases", "Access cases"
	case notify.KindOwnershipReattestation:
		return "/owners", "Owners"
	}
	return "", ""
}

// consoleLink gives the whole address of a console page when the installation knows its
// public address. Without it, a path leads nowhere from a mail, so the text names the page
// and what to look for. Home and the notifications page tell the operator which setting is missing.
func consoleLink(origin, path, page, lookFor string) string {
	if origin != "" {
		return "Open " + origin + path
	}
	return "Sign in to your trstctl console, open " + page + " and look for " + lookFor + "."
}
