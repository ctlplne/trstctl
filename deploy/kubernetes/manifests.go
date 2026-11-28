// SPDX-License-Identifier: BUSL-1.1

// Package kubernetes embeds the Kubernetes deployment manifests for the trstctl
// agent — the namespace, the trstctl Issuer/ClusterIssuer/Certificate CRDs,
// separate service accounts and RBAC, the node DaemonSet, and the issuer
// Deployment — so they ship inside the
// binary and are validated by tests.
package kubernetes

import "embed"

// Manifests holds the agent's Kubernetes YAML (namespace, trstctl issuer and
// Certificate CRDs, RBAC, node DaemonSet, issuer Deployment).
//
//go:embed *.yaml
var Manifests embed.FS
