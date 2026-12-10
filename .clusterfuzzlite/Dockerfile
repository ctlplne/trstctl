# ClusterFuzzLite build image for trstctl's Go native fuzz targets (FUZZ-003).
# The OSS-Fuzz base supplies compile_native_go_fuzzer_v2 and libFuzzer, while
# the digest-pinned toolchain stage supplies the exact Go release required by
# go.mod. OSS-Fuzz can lag the language release; using its ambient Go would make
# every fuzzer disappear at compile time when the module advances.
FROM scratch AS source-context
COPY internal /internal
COPY ee /ee

FROM golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff AS trstctl-go-toolchain

# Digest-pinned like the toolchain stage (N0072); bump deliberately.
FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:0f5a23f3c8f236aaa8def44a3e2cdddcb67591738478500008fcf7fa1d27c8c3

COPY --from=trstctl-go-toolchain /usr/local/go /usr/local/go
ENV PATH="/usr/local/go/bin:${PATH}" \
    GOTOOLCHAIN=local
RUN test "$(go version)" = "go version go1.26.12 linux/amd64"

# compile_native_go_fuzzer_v2 is a shell wrapper around this source-processing
# tool. Replacing only `go` is insufficient: a helper compiled by Go 1.25 cannot
# load a Go 1.26 package graph. Rebuild the exact helper revision already selected
# by the OSS-Fuzz base, through the Go checksum database, with our pinned compiler.
ARG TRSTCTL_GO_FUZZ_BUILD_VERSION=v0.0.0-20250911191804-fc5dc53b9db8
# The helper loads and type-checks the complete Go package graph before finding
# the entrypoint. Reuse that package list when locating the source declaration.
# Apply the patch to a private copy of the verified module.
COPY .clusterfuzzlite/go-package-list.patch /tmp/trstctl-go-package-list.patch
RUN go mod download -json "github.com/AdamKorcz/go-118-fuzz-build@${TRSTCTL_GO_FUZZ_BUILD_VERSION}" > /tmp/trstctl-go-helper.json \
    && module_dir="$(python3 -c 'import json; print(json.load(open("/tmp/trstctl-go-helper.json"))["Dir"])')" \
    && cp -R "$module_dir" /tmp/trstctl-go-helper \
    && cd /tmp/trstctl-go-helper \
    && chmod u+w . main.go file_walker.go \
    && patch --batch --fuzz=0 -p1 < /tmp/trstctl-go-package-list.patch \
    && GOBIN=/root/go/bin go install -mod=readonly . \
    && cp /root/go/bin/go-118-fuzz-build /root/go/bin/go-118-fuzz-build_v2 \
    && go version -m /root/go/bin/go-118-fuzz-build_v2 | grep -F 'go1.26.12'

# A Go subdirectory is a different package. The pinned wrapper searches its
# children too and rejects the two independent FuzzParseCRL declarations.
COPY .clusterfuzzlite/go-package-lookup.patch /tmp/trstctl-go-package-lookup.patch
RUN patch --batch --fuzz=0 "$(command -v compile_native_go_fuzzer_v2)" /tmp/trstctl-go-package-lookup.patch

COPY . $SRC/trstctl
WORKDIR $SRC/trstctl
COPY .clusterfuzzlite/build.sh $SRC/build.sh
