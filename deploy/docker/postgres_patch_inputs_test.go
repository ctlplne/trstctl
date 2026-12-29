// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"slices"
	"strings"
	"testing"
)

// The base image supplies the unchanged dependency closure. Only these fourteen
// public package blobs may be added, and installation has no network access.
func assertPostgresPatchConstruction(t *testing.T, df string) {
	t.Helper()
	for _, problem := range postgresPatchConstructionErrors(df) {
		t.Error(problem)
	}
}

// reviewedPostgresRuns are the only commands the PostgreSQL Dockerfile starts.
var reviewedPostgresRuns = []string{
	`RUN --network=none apk add --no-network /tmp/trstctl-postgres-patches/*.apk \`,
	"RUN rm -f /usr/local/bin/gosu && test ! -e /usr/local/bin/gosu",
	`RUN mkdir -p /out/trust \`,
	`RUN CGO_ENABLED=0 GOFLAGS=-mod=mod go run ./tools/notices -source-only \`,
	`RUN --network=none sh /tmp/os-packages.sh "${VERSION}" / /usr/share/licenses/trstctl/OS_PACKAGES.txt && rm /tmp/os-packages.sh`,
}

func postgresPatchConstructionErrors(df string) []string {
	var problems []string
	required := []string{
		"ARG TARGETARCH",
		"COPY internal/crypto/crewjamsaml/go.mod internal/crypto/crewjamsaml/go.sum ./internal/crypto/crewjamsaml/",
		"FROM scratch AS patches",
		// TOOL-O1: each fetching stage takes its base from ALPINE_MIRROR, the
		// Alpine CDN by default; the checksums hold whichever serves them.
		"ARG ALPINE_MIRROR=https://dl-cdn.alpinelinux.org/alpine",
		"COPY --from=patches /${TARGETARCH}/ /tmp/trstctl-postgres-patches/",
		"RUN --network=none apk add --no-network /tmp/trstctl-postgres-patches/*.apk",
		"&& rm -rf /tmp/trstctl-postgres-patches",
		"ADD --checksum=sha256:4d83ddbbfb98473a7a203abcef0388a1ded210d9e08d9605cc3efb1f5904c817 ${ALPINE_MIRROR}/v3.24/main/x86_64/libcrypto3-3.5.10-r0.apk /amd64/libcrypto3-3.5.10-r0.apk",
		"ADD --checksum=sha256:f854b75592662f5cf4057386deda2af70b88cf24c688ab516c45bb08039534a4 ${ALPINE_MIRROR}/v3.24/main/x86_64/libssl3-3.5.10-r0.apk /amd64/libssl3-3.5.10-r0.apk",
		"ADD --checksum=sha256:8306e5bb577696c9069fe1dfd9e1dcc39d2d481c6a1b0e707fd03c3e21aa6aa2 ${ALPINE_MIRROR}/v3.24/main/x86_64/libuuid-2.42.3-r1.apk /amd64/libuuid-2.42.3-r1.apk",
		"ADD --checksum=sha256:98038bb712e8e3e9c89e892760c509c4ae2f48a8052d5a5d10973b69c0379ee2 ${ALPINE_MIRROR}/v3.24/main/aarch64/libcrypto3-3.5.10-r0.apk /arm64/libcrypto3-3.5.10-r0.apk",
		"ADD --checksum=sha256:48f49e5943321632c10d331fe6b27e4e5340df1573f5ee3a42fbe37b63311dc4 ${ALPINE_MIRROR}/v3.24/main/aarch64/libssl3-3.5.10-r0.apk /arm64/libssl3-3.5.10-r0.apk",
		"ADD --checksum=sha256:9ce20c7ffe2ccaa7c321893c10564abbca13c3f2edb82f60a35f1f68e004f86c ${ALPINE_MIRROR}/v3.24/main/aarch64/libuuid-2.42.3-r1.apk /arm64/libuuid-2.42.3-r1.apk",
		"ADD --checksum=sha256:a3b1ce37f7196f6996a01815b530cbabbef2240880d453302b5a6e5bc9f24dc2 ${ALPINE_MIRROR}/v3.24/main/x86_64/busybox-1.37.0-r35.apk /amd64/busybox-1.37.0-r35.apk",
		"ADD --checksum=sha256:be137b9cc3e728ce2535d1f32eaeb7700865e7595562c61a2962913e21bf7b6e ${ALPINE_MIRROR}/v3.24/main/x86_64/busybox-binsh-1.37.0-r35.apk /amd64/busybox-binsh-1.37.0-r35.apk",
		"ADD --checksum=sha256:3a900c49c9e56dd4350f53cc8bf906b7d92aaa95b7f7467d677329bce8dd01c5 ${ALPINE_MIRROR}/v3.24/main/x86_64/krb5-libs-1.22.5-r0.apk /amd64/krb5-libs-1.22.5-r0.apk",
		"ADD --checksum=sha256:80d68aab6e9dbab419e3c0b1db4ad09ba3bd383fcb70661508fc2f1a2625bbcf ${ALPINE_MIRROR}/v3.24/main/x86_64/ssl_client-1.37.0-r35.apk /amd64/ssl_client-1.37.0-r35.apk",
		"ADD --checksum=sha256:98d432c13f7dfcfa0e8d2c5d7e10a4f7a8d82149fb29cf22ca717b94fd96c6c9 ${ALPINE_MIRROR}/v3.24/main/aarch64/busybox-1.37.0-r35.apk /arm64/busybox-1.37.0-r35.apk",
		"ADD --checksum=sha256:85d13cc9ae34f3d91be5faa35887691a8297cc88df1c0cafde5a9ee10850b238 ${ALPINE_MIRROR}/v3.24/main/aarch64/busybox-binsh-1.37.0-r35.apk /arm64/busybox-binsh-1.37.0-r35.apk",
		"ADD --checksum=sha256:d8c57a8ea07da9f2217eef0498e77b163c76367825617351e1521d639f5746e1 ${ALPINE_MIRROR}/v3.24/main/aarch64/krb5-libs-1.22.5-r0.apk /arm64/krb5-libs-1.22.5-r0.apk",
		"ADD --checksum=sha256:f4b4e14d4497ae214c77ecd3b2a0715819f00dcd4034d6a41cc7a0273a3c7349 ${ALPINE_MIRROR}/v3.24/main/aarch64/ssl_client-1.37.0-r35.apk /arm64/ssl_client-1.37.0-r35.apk",
		// The trust store (eMudhra response, Part 1): one pinned Alpine bundle
		// package, filtered by the shipped distrust list in a Go build stage,
		// copied over the base image's bundle. Reviewed construction, no
		// network at install time, no other trust input.
		"FROM scratch AS trust-source",
		"ADD --checksum=sha256:bb008f6d214b6af7576324659856fb63dc8dcb4373f8345ff706388696f1254d ${ALPINE_MIRROR}/v3.24/main/x86_64/ca-certificates-bundle-20261020-r0.apk /ca-certificates-bundle-20261020-r0.apk",
		"COPY --from=trust-source /ca-certificates-bundle-20261020-r0.apk /tmp/trust/ca-certificates-bundle.apk",
		"trustbundle filter -in /tmp/trust/ca-certificates-bundle.apk -out /out/trust/ca-certificates.crt -report /out/trust/report.json -expect 112",
		"COPY --from=trust /out/trust/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt",
		// The image's license files: the texts of what trstctl adds, written in
		// the trust stage, and the list of the base packages, written from the
		// final package database without network.
		"COPY LICENSE NOTICE ./",
		"COPY tools/notices ./tools/notices",
		"COPY --from=trust /out/licenses /usr/share/licenses/trstctl",
		"COPY deploy/docker/os-packages.sh /tmp/os-packages.sh",
		"&& cp tools/notices/texts/postgresql-16.16/COPYRIGHT /out/licenses/LICENSE.PostgreSQL",
	}
	for _, want := range required {
		if !strings.Contains(df, want) {
			problems = append(problems, "missing immutable PostgreSQL package construction: "+want)
		}
	}
	if strings.Count(df, "ADD ") != 15 || strings.Count(df, "COPY ") != 11 || strings.Count(df, " apk add ") != 1 {
		problems = append(problems, "unexpected PostgreSQL package input or installation command")
	}
	for _, line := range strings.Split(df, "\n") {
		if strings.HasPrefix(line, "RUN ") && !slices.Contains(reviewedPostgresRuns, line) {
			problems = append(problems, "unreviewed PostgreSQL runtime construction: "+line)
		}
	}
	return problems
}

func TestPostgresPatchConstructionRejectsMutableInputs(t *testing.T) {
	df := readArtifact(t, "Dockerfile.postgres")
	if problems := postgresPatchConstructionErrors(df); len(problems) != 0 {
		t.Fatal(problems)
	}
	for name, changed := range map[string]string{
		"network install": strings.Replace(df, "RUN --network=none apk add --no-network", "RUN apk add --no-cache", 1),
		"unpinned input":  strings.Replace(df, "ADD --checksum=sha256:", "ADD --checksum=sha512:", 1),
		"changed package": strings.Replace(df, "libuuid-2.42.3-r1.apk", "libuuid-2.42.3-r2.apk", 1),
		"extra install":   df + "\nRUN apk upgrade\n",
	} {
		t.Run(name, func(t *testing.T) {
			if len(postgresPatchConstructionErrors(changed)) == 0 {
				t.Fatal("mutable or changed package construction accepted")
			}
		})
	}
}
