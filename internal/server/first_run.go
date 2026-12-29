// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// FirstRunActor is the reserved system actor that registers the default
// organization of a fresh install and issues its setup secrets.
const FirstRunActor = "trstctl:first-run"

// FirstRunOrganizationName is the default organization's display name.
const FirstRunOrganizationName = "My organization"

// Install states published by GET /setup/status.
const (
	SetupStatusUnclaimed = "unclaimed"
	SetupStatusClaimed   = "claimed"
	SetupStatusDisabled  = "disabled"
)

// FirstRunSettings is everything the first-run step needs from the deployment.
// Run builds it from configuration; a nil Deps.FirstRun leaves first run off.
type FirstRunSettings struct {
	Setup config.Setup
	// Eligible is false when an identity provider or a managed-offering provider
	// tenant is configured: those deployments sign administrators in another way.
	Eligible bool
	// BindAddr is the control plane's listen address (server.addr).
	BindAddr string
	// TLSEnabled says the links use https.
	TLSEnabled bool
	// Fingerprint is the server certificate's SHA-256 (hex, colon free); empty
	// when the server does not use one.
	Fingerprint string
	// CertificateFile says that the certificate is the operator's own (server.tls.mode=file),
	// not the built-in self-signed one.
	CertificateFile bool
	// PublicOrigin is server.public_origin: when set, the setup link names it.
	PublicOrigin string
	// PublishedPort is server.published_port: the port of the link when people reach
	// the service by another one than it listens on.
	PublishedPort string
	// IsTerminal reports whether stderr is a terminal. Nil means the real check.
	IsTerminal func() bool
	// InContainer reports whether the process runs in a container or under an
	// orchestrator, where stderr is captured by a log driver even when it is a
	// terminal. Nil means the real check.
	InContainer func() bool
	// Stderr receives the printed link. Nil means os.Stderr.
	Stderr io.Writer
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// FirstRunSettingsFromConfig derives the settings from the effective configuration.
func FirstRunSettingsFromConfig(cfg *config.Config) FirstRunSettings {
	return FirstRunSettings{
		Setup:    cfg.Setup,
		Eligible: cfg.Setup.FirstRunEnabled() && !cfg.Auth.IdentityProviderConfigured() && strings.TrimSpace(cfg.Server.ManagedOfferingProviderTenantID) == "",
		BindAddr: cfg.Server.Addr, TLSEnabled: cfg.Server.TLS.Mode != config.TLSDisabled,
		CertificateFile: cfg.Server.TLS.Mode == config.TLSFile,
		PublicOrigin:    strings.TrimSpace(cfg.Server.PublicOrigin), PublishedPort: cfg.Server.PublishedPort,
	}
}

type firstRunner struct {
	st       *store.Store
	log      *events.Log
	protect  orchestrator.ResultProtector
	logger   *slog.Logger
	settings FirstRunSettings
	// With a kernel-assigned port, the leader cannot issue a usable setup URL
	// until the HTTP listener has published its address. Closing this channel
	// also makes the address visible after a subsequent leader election.
	listenerReady chan struct{}
}

func newFirstRunner(d Deps) *firstRunner {
	logger := d.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s := *d.FirstRun
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Stderr == nil {
		s.Stderr = os.Stderr
	}
	if s.IsTerminal == nil {
		s.IsTerminal = stderrIsTerminal
	}
	if s.InContainer == nil {
		s.InContainer = runningInContainer
	}
	return &firstRunner{st: d.Store, log: d.Log, protect: d.IdempotencyResultProtector, logger: logger, settings: s}
}

// stderrIsTerminal reports whether stderr is an interactive terminal: a
// character device that is not the null device.
func stderrIsTerminal() bool {
	info, err := os.Stderr.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(info, null)
}

// runningInContainer checks Docker's and Podman's marker files.
// A container's pseudo-terminal (docker run -t,
// tty: true) is captured by the log driver, so it must not count as a person at
// a terminal.
func runningInContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	return false
}

// RunFirstRun is the leader-only first-run worker. It makes a bounded number
// of attempts and returns; a failure is logged and never blocks serving.
func (s *Server) RunFirstRun(ctx context.Context) {
	if s.firstRun == nil {
		return
	}
	if ready := s.firstRun.listenerReady; ready != nil {
		select {
		case <-ready:
		case <-ctx.Done():
			return
		}
	}
	delay := time.Second
	for attempt := 1; attempt <= 5; attempt++ {
		err := s.firstRun.Run(ctx)
		if err == nil || ctx.Err() != nil {
			return
		}
		s.logger.Warn("first-run setup step failed", slog.Int("attempt", attempt), slog.String("error", err.Error()))
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
			delay *= 2
		}
	}
}

// Run is one first-run pass: register the default organization if the install
// is empty, then issue a fresh setup secret and deliver it, unless the install
// is claimed. Every decision is made in the database under an advisory lock.
func (f *firstRunner) Run(ctx context.Context) error {
	linkPath := f.settings.Setup.LinkFile
	if !f.settings.Setup.FirstRunEnabled() || !f.settings.Eligible {
		// First run is off here; a link left by an earlier configuration must not linger.
		return firstrun.RemoveLinkFile(linkPath)
	}
	ctx = events.ContextWithActor(ctx, events.Actor{Subject: FirstRunActor})
	return f.st.WithFirstRunLock(ctx, func(ctx context.Context) error {
		tenantID, count, err := f.st.SoleTenantID(ctx)
		if err != nil {
			return fmt.Errorf("first run: inspect tenants: %w", err)
		}
		switch {
		case count > 1:
			return firstrun.RemoveLinkFile(linkPath)
		case count == 0:
			if tenantID, err = f.registerDefaultTenant(ctx); err != nil {
				return err
			}
		default:
			state, found, err := f.st.InstallStateFor(ctx, tenantID)
			if err != nil {
				return fmt.Errorf("first run: read install state: %w", err)
			}
			if !found {
				ours, err := registeredByFirstRun(ctx, f.log, f.st, tenantID)
				if err != nil {
					return err
				}
				if !ours {
					return firstrun.RemoveLinkFile(linkPath)
				}
			} else if state.State == store.InstallClaimed {
				return firstrun.MarkClaimed(linkPath)
			}
		}
		return f.issueAndDeliver(ctx, tenantID)
	})
}

func (f *firstRunner) registerDefaultTenant(ctx context.Context) (string, error) {
	tenantID := uuid.NewString()
	payload, err := json.Marshal(struct {
		Name string `json:"name"`
	}{Name: FirstRunOrganizationName})
	if err != nil {
		return "", err
	}
	if _, err := orchestrator.ExecuteTenantRegistration(ctx, f.log, f.st,
		projections.New(f.st, projections.WithCanonicalEventSource(f.log)),
		orchestrator.NewIdempotency(f.st, orchestrator.WithResultProtector(f.protect)),
		orchestrator.TenantRegistrationCommand{
			TenantID: tenantID, Name: FirstRunOrganizationName, IdempotencyKey: "first-run-tenant:" + tenantID,
			InitialOnly: true, RequestMaterial: payload,
			PayloadAt: func(time.Time) ([]byte, error) { return append([]byte(nil), payload...), nil },
		}); err != nil {
		return "", fmt.Errorf("first run: register the default organization: %w", err)
	}
	// Owner decision 2026-10-24: a new tenant starts with control-plane key
	// generation off. The decision has a stable ID, so a rerun records it once.
	if _, err := orchestrator.NewOrchestrator(f.log, f.st, nil).SetControlPlaneKeygen(ctx, tenantID, projections.ControlPlaneKeygenSet{
		Enabled: false, Source: store.ControlPlaneKeygenSourceRegistration,
		Reason: "a new tenant starts with control-plane key generation off",
	}); err != nil {
		return "", fmt.Errorf("first run: record the new tenant's key generation default: %w", err)
	}
	f.logger.Info("first run: registered the default organization")
	return tenantID, nil
}

// registeredByFirstRun reports whether the tenant's registration event names
// the first-run actor: the way a restart after a crash between registration
// and the first secret adopts its own tenant and no one else's.
func registeredByFirstRun(ctx context.Context, log *events.Log, st *store.Store, tenantID string) (bool, error) {
	tenant, err := st.GetTenant(ctx, tenantID)
	if err != nil {
		return false, fmt.Errorf("first run: read tenant: %w", err)
	}
	if tenant.EventSeq == 0 {
		return false, nil
	}
	var ours bool
	err = log.WithHistoryRead(ctx, func(readCtx context.Context) error {
		ev, found, err := log.EventAtSequence(readCtx, tenant.EventSeq)
		if err != nil {
			return err
		}
		ours = found && ev.Type == projections.EventTenantRegistered && ev.TenantID == tenantID &&
			ev.Actor != nil && ev.Actor.Subject == FirstRunActor
		return nil
	})
	return ours, err
}

// Status answers GET /setup/status: only the install's state. An install that was
// claimed stays claimed when an identity provider is configured later; disabled means
// that nobody can claim it.
func (f *firstRunner) Status(ctx context.Context) (string, error) {
	tenantID, count, err := f.st.SoleTenantID(ctx)
	if err != nil {
		return "", err
	}
	claimable := f.settings.Setup.FirstRunEnabled() && f.settings.Eligible
	switch {
	case count == 0 && claimable:
		return SetupStatusUnclaimed, nil
	case count > 1:
		return f.statusWithSeveralOrganizations(ctx)
	case count != 1:
		return SetupStatusDisabled, nil
	}
	state, found, err := f.st.InstallStateFor(ctx, tenantID)
	if err != nil {
		return "", err
	}
	switch {
	case found && state.State == store.InstallClaimed:
		return SetupStatusClaimed, nil
	case !claimable:
		return SetupStatusDisabled, nil
	case found:
		return SetupStatusUnclaimed, nil
	}
	ours, err := registeredByFirstRun(ctx, f.log, f.st, tenantID)
	if err != nil || !ours {
		return SetupStatusDisabled, err
	}
	return SetupStatusUnclaimed, nil
}

// statusWithSeveralOrganizations answers once a second organization exists. An
// install whose first organization was claimed stays claimed. Nothing else can
// be claimed any more, so every other state is disabled; the claim route
// refuses every code while more than one organization exists.
func (f *firstRunner) statusWithSeveralOrganizations(ctx context.Context) (string, error) {
	first, found, err := f.st.FirstTenantID(ctx)
	if err != nil || !found {
		return SetupStatusDisabled, err
	}
	state, found, err := f.st.InstallStateFor(ctx, first)
	if err != nil {
		return "", err
	}
	if found && state.State == store.InstallClaimed {
		return SetupStatusClaimed, nil
	}
	return SetupStatusDisabled, nil
}

// issueAndDeliver supersedes any live setup secret, issues a new one and hands
// it to the person: printed on a terminal, written to the private link file, or
// (pre-seeded) not shown at all. Only the hash reaches the event log.
func (f *firstRunner) issueAndDeliver(ctx context.Context, tenantID string) error {
	set := f.settings.Setup
	now := f.settings.Now().UTC()
	orch := orchestrator.NewOrchestrator(f.log, f.st, nil)
	active, hasActive, err := f.st.ActiveSetupSecret(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("first run: read the live setup secret: %w", err)
	}

	var canonical []byte
	delivery := projections.SetupDeliveryFile
	var expires time.Time
	preseeded := strings.TrimSpace(set.SecretFile) != ""
	if preseeded {
		if canonical, err = readPreseededSecret(set.SecretFile); err != nil {
			return err
		}
		delivery = projections.SetupDeliveryPreseeded
		// The lifetime starts at the first boot and is not extended by restarts.
		first := now
		if state, found, err := f.st.InstallStateFor(ctx, tenantID); err == nil && found {
			first = state.UpdatedAt
		}
		expires = first.Add(config.MaxSetupSecretTTL)
	} else {
		if canonical, err = firstrun.GenerateSecret(); err != nil {
			return fmt.Errorf("first run: generate the setup secret: %w", err)
		}
		ttl, err := set.SecretTTLDuration()
		if err != nil {
			return err
		}
		expires = now.Add(ttl)
	}
	defer secret.Wipe(canonical)
	hash := firstrun.Hash(canonical)

	if preseeded && hasActive && active.Hash == hash {
		// The same pre-seeded secret: nothing to supersede or re-issue.
		_ = firstrun.RemoveLinkFile(set.LinkFile)
		f.logger.Info("first run: the pre-seeded setup secret is in place", slog.Time("expires_at", active.ExpiresAt))
		return nil
	}
	if hasActive {
		if err := orch.RevokeSetupSecret(ctx, tenantID, projections.SetupSecretRevoked{
			SecretID: active.SecretID, Reason: projections.SetupRevokedSuperseded, RevokedAt: now,
		}); err != nil {
			return fmt.Errorf("first run: supersede the earlier setup secret: %w", err)
		}
	}

	// A terminal inside a container is a log sink, not a person: print there only
	// when setup.print_link=always asks for it; otherwise the link file is used.
	terminal := !preseeded && set.PrintLink != config.SetupPrintLinkNever && f.settings.IsTerminal() && !set.KubernetesPod && !f.settings.InContainer()
	always := !preseeded && set.PrintLink == config.SetupPrintLinkAlways
	writeFile := !preseeded && !terminal
	if always {
		writeFile = true
	}
	if terminal {
		delivery = projections.SetupDeliveryTerminal
	}
	if err := orch.IssueSetupSecret(ctx, tenantID, projections.SetupSecretIssued{
		SecretID: uuid.NewString(), Hash: hash, IssuedAt: now, ExpiresAt: expires, Delivery: delivery,
	}); err != nil {
		return fmt.Errorf("first run: record the setup secret: %w", err)
	}

	if preseeded {
		_ = firstrun.RemoveLinkFile(set.LinkFile)
		f.logger.Info("first run: setup secret read from setup.secret_file; it is not printed", slog.Time("expires_at", expires))
		return nil
	}
	link := f.buildLink(canonical, expires)
	defer link.Wipe()
	if writeFile {
		if err := firstrun.WriteLinkFile(set.LinkFile, link); err != nil {
			return fmt.Errorf("first run: write the setup link file: %w", err)
		}
		// A claim may have committed while this pass ran: after a claim the file
		// must end as the claimed marker, never as a dead link.
		if state, found, err := f.st.InstallStateFor(ctx, tenantID); err == nil && found && state.State == store.InstallClaimed {
			_ = firstrun.MarkClaimed(set.LinkFile)
			return nil
		}
		f.logger.Info("first run: one-time setup link written; run `trstctl setup-link` to show it",
			slog.String("path", set.LinkFile), slog.Time("expires_at", expires))
	} else {
		// A link left by an earlier non-terminal start is no longer valid.
		_ = firstrun.RemoveLinkFile(set.LinkFile)
	}
	if terminal || always {
		f.printLink(link)
		f.logger.Info("first run: one-time setup link printed to stderr", slog.Time("expires_at", expires))
	}
	return nil
}

// buildLink assembles the one-time URL. The secret is in the fragment, so a
// browser never sends it to the server or in a Referer header. The URL is built
// once in a preallocated buffer, so no earlier copy of the secret is left behind.
func (f *firstRunner) buildLink(canonical []byte, expires time.Time) firstrun.Link {
	base := f.linkBase()
	grouped := firstrun.Group(canonical)
	defer secret.Wipe(grouped)
	url := make([]byte, 0, len(base)+len("/setup#code=")+len(grouped))
	url = append(url, base...)
	url = append(url, "/setup#code="...)
	url = append(url, grouped...)
	return firstrun.Link{URL: url, ExpiresAt: expires, Fingerprint: f.settings.Fingerprint, Note: f.linkNote()}
}

// linkNote says which part of the link to replace when the service listens on every address
// of its machine, as it does in a container: it cannot know by which one people reach it.
// With server.public_origin the link already uses the right one.
func (f *firstRunner) linkNote() string {
	if o, err := config.ParsePublicOrigin(f.settings.PublicOrigin); f.settings.PublicOrigin != "" && err == nil && o.Host != "" {
		return ""
	}
	_, port, wildcard := linkHostPort(f.settings.BindAddr)
	if !wildcard {
		return ""
	}
	otherPort := ", and " + port + " with the port that leads here if it is another one"
	if f.settings.PublishedPort != "" {
		otherPort = ""
	}
	return "The service listens on " + strings.TrimSpace(f.settings.BindAddr) + " and cannot know the address you reach it by: " +
		"replace \"localhost\" in the link with this machine's name or address when you open it from another computer" +
		otherPort + ". Set server.public_origin to get the right link."
}

// linkBase is the origin the links name: server.public_origin when set, else the
// listen address.
func (f *firstRunner) linkBase() string {
	if f.settings.PublicOrigin != "" {
		if o, err := config.ParsePublicOrigin(f.settings.PublicOrigin); err == nil && o.Host != "" {
			return o.String()
		}
	}
	host, port, _ := linkHostPort(f.settings.BindAddr)
	if f.settings.PublishedPort != "" {
		port = f.settings.PublishedPort
	}
	scheme := "https"
	if !f.settings.TLSEnabled {
		scheme = "http"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// linkHostPort turns the listen address into the host and port of the link. A
// wildcard bind has no host a browser can use, so the link says localhost and
// the printed text tells the person to substitute the machine's name.
func linkHostPort(addr string) (host, port string, wildcard bool) {
	h, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "localhost", "8443", true
	}
	if ip := net.ParseIP(h); h == "" || (ip != nil && ip.IsUnspecified()) {
		return "localhost", p, true
	}
	return h, p, false
}

func (f *firstRunner) printLink(l firstrun.Link) {
	// Preallocated and wiped through a closure: the buffer never grows, so the
	// printed link lives in one array that is zeroed when the write is done.
	b := bytes.NewBuffer(make([]byte, 0, len(l.URL)+2048))
	defer func() { secret.Wipe(b.Bytes()) }()
	b.WriteString("\nOpen this one-time link in a browser to set up the first administrator (it works once and expires at " +
		l.ExpiresAt.UTC().Format(time.RFC3339) + "):\n\n  ")
	b.Write(l.URL)
	b.WriteString("\n\n")
	if l.Fingerprint != "" {
		b.WriteString("Server certificate SHA-256: " + l.Fingerprint + "\n")
		b.WriteString(certificateNote(f.settings.CertificateFile) + "\n")
	}
	if l.Note != "" {
		b.WriteString(l.Note + "\n")
	}
	b.WriteString("This link is not written to the log. Restarting the service while the install is unclaimed issues a new link.\n\n")
	_, _ = f.settings.Stderr.Write(b.Bytes())
}

// certificateNote says which certificate the fingerprint of a setup link names.
func certificateNote(fromFile bool) string {
	if fromFile {
		return "This is the certificate in server.tls.cert_file. Behind a load balancer or proxy, the browser shows that one's certificate instead."
	}
	return "Your browser will warn about the certificate because the built-in certificate is self-signed; that is expected, and you can compare the fingerprint above with the one the browser shows."
}

// readPreseededSecret reads the operator-supplied secret from its file and
// returns it in canonical form. The raw read is wiped.
func readPreseededSecret(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304,G703 -- operator-configured setup.secret_file path (CWE-22)
	if err != nil {
		return nil, fmt.Errorf("first run: read setup.secret_file: %w", err)
	}
	defer secret.Wipe(raw)
	canonical, ok := firstrun.Normalize(bytes.TrimSpace(raw))
	if !ok {
		return nil, fmt.Errorf("first run: setup.secret_file: %w", firstrun.ErrNotASecret)
	}
	if err := firstrun.CheckEntropy(canonical); err != nil {
		secret.Wipe(canonical)
		return nil, fmt.Errorf("first run: setup.secret_file: %w", err)
	}
	return canonical, nil
}

// ServerCertFingerprint returns the SHA-256 of the control plane's server
// certificate (the first certificate of the trust chain), or "" when the
// server serves plaintext. Creating the internal certificate here, before the
// listener, makes the fingerprint printed with the link the one the listener serves.
func ServerCertFingerprint(tlsCfg config.TLS) (string, error) {
	if tlsCfg.Mode == config.TLSDisabled {
		return "", nil
	}
	sc, err := controlPlaneServerCert(tlsCfg)
	if err != nil {
		return "", err
	}
	return pemFingerprint(sc.TrustPEM)
}

var errNoCertificate = errors.New("server certificate has no PEM block")

// pemFingerprint is the SHA-256 of the first certificate in a PEM chain.
func pemFingerprint(chain []byte) (string, error) {
	block, _ := pem.Decode(chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errNoCertificate
	}
	return crypto.SHA256Hex(block.Bytes), nil
}

// firstRunSettingsForRun derives first-run settings without opening key files.
func firstRunSettingsForRun(cfg *config.Config) *FirstRunSettings {
	// A cluster that imports from a peer takes the peer's organizations; one of
	// its own would stand beside them.
	if !cfg.Setup.FirstRunEnabled() || cfg.Federation.Enabled {
		return nil
	}
	s := FirstRunSettingsFromConfig(cfg)
	return &s
}
