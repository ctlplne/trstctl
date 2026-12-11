# A PKCS #11 3.2 software token (Kryoptic, from Fedora's own packages) beside
# the Go toolchain, for the ML-DSA token tests. SoftHSM's released versions do
# not offer ML-DSA.
ARG BUILD_IMAGE
FROM ${BUILD_IMAGE} AS go

FROM fedora:43@sha256:f01112b9a1f1d0504ad962d9adfa401425033f8ab067e0a821904ebdde5b8ca5

RUN dnf -y install --setopt=install_weak_deps=False \
        ca-certificates \
        findutils \
        gcc \
        glibc-devel \
        kryoptic \
        opensc \
    && dnf clean all

COPY --from=go /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
