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

## Core and paid screens

There is one console and one build. The paid screens are in `ee/web/src`, under
their own license. The same `make web` builds the console with them when that
folder is there, and a complete console without them when it is not.

- `ee/web/src/index.ts` exports the one value that the paid console adds: routes,
  navigation entries, panels for named places on Core pages, and its message
  catalog. `src/edition/core.ts` is its empty twin and `src/edition/types.ts` the type.
- Core code imports only `@paid-console`, never a file under `ee/`. A lint rule
  and `src/__tests__/console_edition.test.tsx` hold that. Paid screens import the
  Core with `@/...` and each other with relative paths.
- `edition.mjs` decides which console is built. Vite, Vitest, Storybook, ESLint,
  the type check and the message tools ask it. `TRSTCTL_CONSOLE_EDITION=core`
  builds the Core console while `ee/` is there, so that you can test both.
- `npm run check:core` builds the Core console into a throwaway folder and fails
  when a file or a sentence from `ee/` is in it. The build writes which source
  went into which file to `.build-report/`, which does not ship.
- `make web-core` (from the repository root) copies the checkout without `ee/`
  and runs `make web` in the copy.

`internal/webui/dist` in the repository is the console with the paid screens.
`internal/webui/SOURCE_DIGEST` names its edition and inputs, so after removing
`ee/` run `make web` before you test or build the control plane.

### Add a paid page

1. Write the screen under `ee/web/src/pages/`, and its tests under
   `ee/web/src/__tests__/`. Put its sentences in `ee/web/src/i18n/messages.ts`, then
   run `npm run gen:i18n-runtime` and `npm run i18n:check`.
   A package that no paid screen imports yet also needs its line under `paths`
   in `tsconfig.json`, or the type check does not find it.
2. Add `{ path, plane, load }` to `routes` in `ee/web/src/index.ts`. Use
   `plane: "shell"` for a page in the console frame and `"standalone"` for a page
   with its own sign-in. `load` imports the screen, so that it loads on first use.
3. For a menu entry, add `{ space, group, item }` to `navigation`; `group` is the
   label key of a group of that space in `src/lib/navigation.ts`.
   A menu label is a Core sentence: the menu renders before the paid catalog loads.

The paid sentences load with the first paid screen (`src/edition/paidMessages.ts`),
so a paid sentence is not available to Core code or at the first paint.

### Add a panel on a Core page

1. Name the place and what the page hands to the panel in `PaidPanelProps` in
   `src/edition/types.ts`, and add its line to `loaded` in `src/edition/PaidPanel.tsx`.
2. Put `<PaidPanel place="..." props={...} />` on the Core page. It shows nothing
   without the paid console.
3. Add the loader for that place to `panels` in `ee/web/src/index.ts`.

A panel for a paid feature asks `useFeatureMode` what the license allows: with
`off` it shows one sentence that names the license and no control; with
`read_only` it shows what exists and says why the controls for new things are
gone.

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
