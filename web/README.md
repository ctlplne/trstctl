# trstctl web UI

The trstctl web console (F12): React 18 + Vite + TypeScript + Tailwind, with
shadcn-style components, an OIDC login flow, and read-only inventory dashboards.

## Develop

```sh
npm install
npm run dev        # Vite dev server on :5173, proxying /api and /auth to :8080
```

## Test and build

```sh
npm run typecheck  # tsc --noEmit
npm test           # Vitest (component + axe accessibility tests)
npm run build      # tsc + Vite build -> ../internal/webui/dist (embedded by the Go binary)
```

Accessibility procurement evidence lives in `docs/accessibility-vpat.md`. CI uploads
the current `a11y-evidence-receipt` JSON artifact after the Vitest + axe run.

`npm run build` emits into `internal/webui/dist`, which the control-plane binary
embeds with `//go:embed` and serves from `internal/webui` (SPA fallback). From the
repository root, `make web` runs the install + build.

### Exercise a fresh first-administrator install

Start a disposable, unclaimed installation and trust its public HTTPS certificate
in the test browser. Save only the first line from `trstctl setup-link`, the
full loopback URL, in an owner-only regular file (mode 0600). Keep the expiry
and certificate fingerprint out of that file. Obtain the public issuing CA certificate
from the service host (default `data/ca/issuing-ca.crt`) or copy
`/data/ca/issuing-ca.crt` from the control-plane container. With Node 22,
OpenSSL and the Playwright
browser installed, run this from the repository root:

```sh
TRSTCTL_E2E_SETUP_LINK_FILE=/path/to/private/setup-link \
  TRSTCTL_E2E_ISSUER_CA_FILE=/path/to/issuing-ca.crt \
  npm --prefix web run e2e:first-run -- --browser webkit
```

This test consumes the link, creates the first administrator and a workload
certificate, and completes setup. It verifies the CSR public key, certificate
chain, DNS name and TLS server purpose, then reloads the wizard and checks its
saved state. Each run needs a new installation.

## Layout

- `src/components/AppShell.tsx` — authenticated layout: skip link, banner, primary
  navigation, main landmark; WCAG 2.1 AA baseline, keyboard navigable.
- `src/components/ThemeProvider.tsx` / `ThemeToggle.tsx` — light / dark / system
  (default = OS preference), persisted.
- `src/auth/AuthProvider.tsx` — resolves the session from `/auth/me`; `beginLogin`
  starts the OIDC flow via `/auth/login`. Routes are gated by `RequireAuth`.
- `src/lib/api.ts` — typed client over the REST surface.
- `src/pages/*` — one route component per page (~30 pages). See
  `src/lib/navigation.ts` for the full route/nav map and
  [`DESIGN.md`](DESIGN.md) for the page inventory and visual system.

A separate fresh local installation can exercise passkey sign-in in Chromium. Its
virtual authenticator uses user verification and a discoverable credential. The
browser pins the public TLS key from that installation. The test confirms the
same account again with the passkey and passphrase, checking for a newer
server sign-in time each time. It also signs in with the passphrase on an
IP address and a second local hostname.

```sh
cd web
TRSTCTL_E2E_SETUP_LINK_FILE=/path/to/private/setup-link \
TRSTCTL_E2E_SERVER_CERT_FILE=/path/to/data/tls/internal-server.crt \
  npx playwright test --config e2e/first-passkey.config.ts
```

To exercise independent local approval, use another blank installation and two
isolated Chromium sessions. The test creates a private CA, submits a workload CSR,
switches to independent approvals and invites the second administrator. It checks
the requester and approver identities and verifies the issued leaf against the
selected CA using OpenSSL.

```sh
cd web
TRSTCTL_E2E_SETUP_LINK_FILE=/path/to/private/setup-link \
TRSTCTL_E2E_SERVER_CERT_FILE=/path/to/data/tls/internal-server.crt \
TRSTCTL_E2E_ISSUER_CA_FILE=/path/to/data/ca/issuing-ca.crt \
  npx playwright test --config e2e/first-invitation.config.ts
```
