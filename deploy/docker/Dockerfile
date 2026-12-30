# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# trstctl control-plane image.
#
# Reproducible and minimal: distroless "static" with standard and FIPS image
# gates that each cap the exported runtime filesystem at 300,000,000 bytes.
# Both run unprivileged. It carries the control plane, the isolated signing service
# (AN-4), the in-network agent, and the Kubernetes Operator: in single-node mode
# trstctl supervises trstctl-signer as a child process; the Kubernetes
# DaemonSet runs trstctl-agent from this same image (overriding the entrypoint);
# and the operator Deployment runs trstctl-operator from it the same way. So one
# image serves every topology and there is no separate per-binary image to build
# (OPS-002). All four are static Go binaries. The signer key store's KMS wrap
# adapter is the signer's own `kms-wrap` mode, which trstctl-signer runs again as
# a separate child process.
#
# Reproducibility: CGO is disabled, paths are trimmed, the build id is pinned
# empty, and VCS stamping is turned off (the build context excludes .git — see
# .dockerignore). Version metadata is injected via --build-arg, and the release
# pipeline rewrites layer timestamps to SOURCE_DATE_EPOCH.

ARG GO_VERSION=1.26.12

# Web-build, Go-build, and runtime base images. Declared in the GLOBAL scope
# (before the first FROM) so every FROM can resolve them — a variable in a FROM is
# only substituted from globally-scoped ARGs. The defaults carry the digests
# committed in .github/base-image-digests.env, so a local or compose build runs
# on the same reviewed images as a release; the release pipeline passes the same
# references explicitly (see .github/workflows/release.yml). A test keeps the
# defaults and that file equal.
ARG WEB_BUILD_IMAGE=node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
ARG BUILD_IMAGE=golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0
ARG BASE_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

# Fast audit target used by scripts/ci/docker-context-audit.sh. It exports the
# exact filtered context Docker gives every COPY instruction without pulling a
# build image or compiling code.
FROM scratch AS context-audit
COPY . /context

# ---- web build stage ------------------------------------------------------
# Build the React console from the same source context as the Go binaries. The
# Go embed below must never freeze a stale, previously generated dist directory.
# Run build tools on the builder's native architecture. GOOS/GOARCH below
# select the target for the shipped binaries; cross-image builds should not
# emulate Node and the Go compiler for every source file.
FROM --platform=$BUILDPLATFORM ${WEB_BUILD_IMAGE} AS web-build
WORKDIR /src

# Keep npm's dependency layer independent of application-source changes.
COPY web/package.json web/package-lock.json ./web/
RUN npm --prefix web ci

# The feature-contract generator validates every referenced evidence path, so
# this stage needs the complete Docker-filtered repository context. The final
# image still receives only the built dist directory from this stage.
COPY . .
# Use the report from this build, never a report copied from the checkout.
ENV TRSTCTL_CONSOLE_REPORT=/tmp/console-build.json
RUN npm --prefix web run build
RUN node -p 'require("/tmp/console-build.json").edition' > /tmp/console-edition

# ---- build stage ----------------------------------------------------------
# The package database of the runtime base, which has no shell to read it in.
FROM ${BASE_IMAGE} AS base-packages

FROM --platform=$BUILDPLATFORM ${BUILD_IMAGE} AS build
WORKDIR /src

# Resolve modules first so they cache independently of source changes. A
# transient module-proxy failure (an HTTP/2 stream reset failed the restore
# rehearsal's image build on CI 41661778120) retries twice, 10 s and then 30 s
# later; a missing module or a go.sum mismatch fails all three the same way.
COPY go.mod go.sum ./
COPY internal/crypto/crewjamsaml/go.mod internal/crypto/crewjamsaml/go.sum ./internal/crypto/crewjamsaml/
RUN go mod download || { sleep 10; go mod download; } || { sleep 30; go mod download; }

COPY . .
# Vite writes the verified production bundle here; assets.go embeds this exact
# directory when each Go binary is compiled.
COPY --from=web-build /src/internal/webui/dist ./internal/webui/dist
COPY --from=web-build /tmp/console-edition ./console-edition

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=1970-01-01T00:00:00Z
# BuildKit defines these automatic platform arguments for each build target.
# Redeclare them without defaults so a native arm64 image cannot accidentally
# contain amd64 Go binaries (and vice versa).
ARG TARGETOS
ARG TARGETARCH
# Explicitly select the Go cryptographic module for a regulated image. The
# ordinary image stays on the toolchain default; a FIPS build passes the pinned
# selector used by make fips-build (for example v1.0.0). Keep this in the build
# stage so the control plane and isolated signer receive identical settings.
ARG GOFIPS140=off

ENV CGO_ENABLED=0 \
    GOOS=${TARGETOS} \
    GOARCH=${TARGETARCH} \
    GOFIPS140=${GOFIPS140} \
    GOENV=/tmp/trstctl-build.env

# The source tree decides the edition. EDITION=core or EDITION=official
# requires that exact distribution. Core needs a context without ee/.
# Give every build the same read-only module policy and edition, including
# the signer, agent and FIPS variants. Only fixed flags reach Go.
ARG EDITION=auto
RUN set -eu; edition="$(cat console-edition)"; \
    case "$edition" in \
      core) if [ -e ee ] || [ -L ee ]; then echo 'Core console requires a context without ee/' >&2; exit 1; fi; \
            flags='-mod=readonly -tags=trstctl_core' ;; \
      official) test -f ee/LICENSE; test -f ee/web/src/index.ts; flags=-mod=readonly ;; \
      *) echo 'Unknown console edition' >&2; exit 1 ;; \
    esac; \
    case "$EDITION" in auto|"$edition") ;; *) echo "EDITION must be auto or match the $edition console" >&2; exit 1 ;; esac; \
    printf 'GOFLAGS=%s\n' "$flags" > "$GOENV"; \
    test "$(go env GOFLAGS)" = "$flags"

# The shipped reproducible flags. Build the control plane and the signer with
# identical flags so a rebuild of the same commit yields identical binaries.
ARG LDFLAGS="-s -w -buildid= -X trstctl.com/trstctl/internal/buildinfo.version=${VERSION} -X trstctl.com/trstctl/internal/buildinfo.commit=${COMMIT} -X trstctl.com/trstctl/internal/buildinfo.date=${DATE}"
# The vendor's license signing PUBLIC keys, comma-separated base64 PEM, baked into
# the binaries exactly as `make LICENSE_KEYS_B64=...` does for native builds. A
# customer's signed license verifies only against keys baked here; an empty value
# (the default for local builds) bakes no key, so no license file can verify and
# the deployment stays Community. Public keys only: never pass signing material.
ARG LICENSE_KEYS_B64=""
# The public key of the official agent release publisher, base64 PEM, linked into
# the control plane, which checks the builds of a rollout, and into the agent. An
# empty value trusts no publisher until the owner names one.
ARG AGENT_RELEASE_PUBLIC_KEY_B64=""
RUN go build -trimpath -buildvcs=false -ldflags "${LDFLAGS} -X trstctl.com/trstctl/internal/license.builtinPubKeysB64=${LICENSE_KEYS_B64} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64}" -o /out/trstctl          ./cmd/trstctl
RUN go build -trimpath -buildvcs=false -ldflags "${LDFLAGS} -X trstctl.com/trstctl/internal/license.builtinPubKeysB64=${LICENSE_KEYS_B64}" -o /out/trstctl-signer   ./cmd/trstctl-signer
RUN go build -trimpath -buildvcs=false -ldflags "${LDFLAGS} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64}" -o /out/trstctl-agent    ./cmd/trstctl-agent
RUN go build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o /out/trstctl-operator ./cmd/trstctl-operator
RUN go build -trimpath -buildvcs=false -ldflags "${LDFLAGS}" -o /out/trstctl-authority ./cmd/trstctl-authority
# License texts, third-party notices and the source address of what the image
# holds, read from the programs' own build records and from the console's build.
RUN GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" GOFIPS140=off go run ./tools/notices \
      -version "${VERSION}" -commit "${COMMIT}" -console -binary /out/trstctl -binary /out/trstctl-signer -binary /out/trstctl-agent -binary /out/trstctl-operator -binary /out/trstctl-authority -out /out/licenses
# The packages of the base system, and where the source of the GPL ones is.
COPY --from=base-packages /var/lib/dpkg/status.d /tmp/base/var/lib/dpkg/status.d
RUN sh deploy/docker/os-packages.sh "${VERSION}" /tmp/base /out/licenses/OS_PACKAGES.txt

RUN if [ "${GOFIPS140}" != "off" ]; then \
      if [ "${TARGETOS}/${TARGETARCH}" = "$(go env GOHOSTOS)/$(go env GOHOSTARCH)" ]; then \
        config="$(/out/trstctl --check-config 2>/dev/null)" && \
          printf '%s\n' "$config" | grep -Fx 'crypto.fips.module_active: true' >/dev/null \
          || { echo 'FIPS image control plane did not activate the Go module' >&2; exit 1; }; \
      fi; \
      for binary in trstctl trstctl-signer trstctl-agent trstctl-operator trstctl-authority; do \
        modules="$(go version -m "/out/${binary}")" && \
          printf '%s\n' "$modules" | grep -F "GOFIPS140=${GOFIPS140}" >/dev/null \
          || { echo "FIPS image ${binary} lacks the selected Go module" >&2; exit 1; }; \
      done; \
    fi

# Stage the persistent mount points OWNED BY the nonroot uid (65532). Docker
# initializes an empty named volume from the image's directory at the mount path,
# INCLUDING its ownership — so creating these dirs as 65532 here makes a fresh
# `secrets`/`signer`/`data`/UDS volume writable by the unprivileged process. Without
# it a new named volume is root:root and the nonroot control plane / signer cannot
# create the KEK ("provision credential KEK: open /data/secrets/kek.bin: permission
# denied"). Distroless has no shell, so we stage the tree here and COPY --chown it in.
# 0700 keeps the secret-bearing dirs owner-only; signer and control plane share the
# same uid, so both can read the deployment KEK and reach the UDS. /data/signer-kek
# holds the signer's own KEK and is a volume only the signer mounts (C0032).
# /run/trstctl-signer-keys is where the one-shot backup and restore services mount the signer's key
# store volume, because their /data is the control plane's volume.
RUN install -d -m 0700 -o 65532 -g 65532 \
      /mnt-skel/data /mnt-skel/data/secrets /mnt-skel/data/natsauth /mnt-skel/data/natsconf /mnt-skel/data/signer /mnt-skel/data/signer-kek /mnt-skel/data/ca /mnt-skel/data/tls \
      /mnt-skel/run/trstctl /mnt-skel/run/trstctl-spiffe \
      /mnt-skel/run/trstctl-signer-keys
RUN install -d -m 0750 -o 65532 -g 65532 /mnt-skel/public-trust

# The local click-through demo exercises the real offline-license seam. Its
# image-only target creates a throw-away signing key, bakes only that key's
# public half into the demo control/signer binaries, signs one Provider license,
# and deletes the signing material before the layer is committed. A license
# names installation IDs. Mint a random ID on first use or reuse the ID
# read from a retained demo. Bind that ID in the binaries and non-production
# slot. The ordinary runtime/release target below never inherits this stage,
# key, license, or baked ID: a release installation mints its own ID in its
# database at the first start.
FROM build AS demo-build
RUN test "$(cat console-edition)" = official || { echo 'The Provider demo requires ee/' >&2; exit 1; }
ARG DEMO_INSTALL_ID
ARG DEMO_LICENSE_EXPIRES_AT=2036-01-01T00:00:00Z
RUN set -eu; \
    GOOS="$(go env GOHOSTOS)" GOARCH="$(go env GOHOSTARCH)" go build -trimpath -buildvcs=false -o /tmp/trstctl-license ./cmd/trstctl-license; \
    /tmp/trstctl-license gen-key --private-key /tmp/demo-license-private.pem --public-key /tmp/demo-license-public.pem; \
    demo_install_id="${DEMO_INSTALL_ID:-tci-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')}"; \
    demo_production_install_id="tci-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"; \
    /tmp/trstctl-license sign \
      --private-key /tmp/demo-license-private.pem \
      --out /out/demo-provider-license.json \
      --id trstctl-local-provider-demo \
      --customer "Local Provider demo" \
      --tier provider \
      --managed-customer-band 25 \
      --production-install-id "${demo_production_install_id}" \
      --non-production-install-ids "${demo_install_id}" \
      --issued-at 2026-01-01T00:00:00Z \
      --expires-at "${DEMO_LICENSE_EXPIRES_AT}"; \
    license_keys_b64="$(base64 -w 0 /tmp/demo-license-public.pem)"; \
    demo_ldflags="${LDFLAGS} -X trstctl.com/trstctl/internal/license.builtinPubKeysB64=${LICENSE_KEYS_B64:+${LICENSE_KEYS_B64},}${license_keys_b64} -X trstctl.com/trstctl/internal/license.builtinInstallID=${demo_install_id} -X trstctl.com/trstctl/internal/agentupgrade.officialPublisherKeysB64=${AGENT_RELEASE_PUBLIC_KEY_B64}"; \
    go build -trimpath -buildvcs=false -ldflags "${demo_ldflags}" -o /out/trstctl ./cmd/trstctl; \
    go build -trimpath -buildvcs=false -ldflags "${demo_ldflags}" -o /out/trstctl-signer ./cmd/trstctl-signer; \
    rm -f /tmp/trstctl-license /tmp/demo-license-private.pem /tmp/demo-license-public.pem

# ---- runtime stage --------------------------------------------------------
# Distroless "static" is ~2 MB and ships only CA certificates, tzdata, and a
# nonroot user — no shell, no package manager. The base defaults to the :nonroot
# tag for local builds; the release pipeline resolves it to an immutable @sha256
# digest and builds with that via BASE_IMAGE, so released images pin the exact
# runtime base. BASE_IMAGE is declared in the global scope at the top of this file
# (it must be, to be usable here). See .github/workflows/release.yml ("Resolve …
# by digest").
# Every image uses the same checksum-pinned Alpine bundle after the shipped
# exclusions are applied. The expected count makes any bundle change fail the
# build; the live trust audit checks the remaining roots against Mozilla.
# The x86_64 package supplies identical bundle bytes on every architecture.
FROM scratch AS trust-source
# The pinned Alpine packages in this stage come from ALPINE_MIRROR (TOOL-O1).
ARG ALPINE_MIRROR=https://dl-cdn.alpinelinux.org/alpine
ADD --checksum=sha256:bb008f6d214b6af7576324659856fb63dc8dcb4373f8345ff706388696f1254d ${ALPINE_MIRROR}/v3.24/main/x86_64/ca-certificates-bundle-20261020-r0.apk /ca-certificates-bundle-20261020-r0.apk

FROM build AS trust
COPY --from=trust-source /ca-certificates-bundle-20261020-r0.apk /tmp/trust/ca-certificates-bundle.apk
RUN mkdir -p /out/trust \
 && CGO_ENABLED=0 GOOS=$(go env GOHOSTOS) GOARCH=$(go env GOHOSTARCH) go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o /tmp/trust/trustbundle ./internal/trustbundlecmd/trustbundle \
 && /tmp/trust/trustbundle filter -in /tmp/trust/ca-certificates-bundle.apk -out /out/trust/ca-certificates.crt -report /out/trust/report.json -expect 112

FROM ${BASE_IMAGE} AS runtime
LABEL org.opencontainers.image.source="https://github.com/ctlplne/trstctl"

# Distroless defaults to /home/nonroot. The application deliberately uses
# relative data/* defaults for a local binary, while containers mount persistent
# state at /data. Root makes those same defaults resolve into that mount instead
# of the disposable container layer (AUD-100).
WORKDIR /

COPY --from=build /out/trstctl          /usr/local/bin/trstctl
COPY --from=build /out/trstctl-signer   /usr/local/bin/trstctl-signer
# The agent ships in the same image; the DaemonSet runs it by overriding the
# entrypoint to /usr/local/bin/trstctl-agent (deploy/kubernetes/daemonset.yaml).
COPY --from=build /out/trstctl-agent    /usr/local/bin/trstctl-agent
# The Kubernetes Operator ships in the same image too; its Deployment runs it by
# overriding the entrypoint to /usr/local/bin/trstctl-operator
# (deploy/operator/operator.yaml). One image still serves every topology (OPS-002).
COPY --from=build /out/trstctl-operator /usr/local/bin/trstctl-operator
# The approval authority runs apart from the control plane and the signer, by
# overriding the entrypoint to /usr/local/bin/trstctl-authority.
COPY --from=build /out/trstctl-authority /usr/local/bin/trstctl-authority

COPY --from=build /out/licenses /usr/share/licenses/trstctl

# The image's only trust file (distroless has no shell and no other store): Mozilla's current websites roots and nothing on the
# distrust list, built by the trust stage above.
COPY --from=trust /out/trust/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Persistent mount points, owned by the nonroot uid (staged in the build stage). A
# Docker named volume mounted over one of these inherits 65532 ownership on first
# mount, so the unprivileged signer/control plane can create the KEK, the signer
# keystore, and the UDS. (Kubernetes uses fsGroup/securityContext instead; these
# pre-created dirs are harmless there.)
COPY --from=build --chown=65532:65532 /mnt-skel/data /data
# Copy the parent so Docker preserves each nested directory's 0700 mode. A
# direct COPY of an empty child creates its destination as 0755, and a fresh
# named volume inherits that unsafe mode.
COPY --from=build --chown=65532:65532 /mnt-skel/run /run
COPY --from=build --chown=65532:65532 /mnt-skel/public-trust /public-trust

# 65532 is distroless' "nonroot" uid:gid — the process never runs as root.
USER 65532:65532
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/trstctl"]

# Explicit demo-only image target. Only deploy/demo selects this target; ordinary
# evaluation and release builds select the clean `release` alias below.
FROM runtime AS demo
COPY --from=demo-build /out/trstctl /usr/local/bin/trstctl
COPY --from=demo-build /out/trstctl-signer /usr/local/bin/trstctl-signer
COPY --from=demo-build --chown=65532:65532 /out/demo-provider-license.json /etc/trstctl/demo-provider-license.json

# Keep the clean production image as Docker's default final stage. This alias is
# deliberately after `demo`: a bare Docker build must never inherit the demo trust
# anchor or its Provider entitlement just because Docker selects the last stage.
FROM runtime AS release
