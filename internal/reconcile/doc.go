// SPDX-License-Identifier: BUSL-1.1

// Package reconcile assembles the XREC runtime for the core attach
// seam (cmd/trstctl/attach_families.go). The server sees only generic seams.
//
// The assembled runtime is the system embodiment of the XREC filing
// (XREC-claims-1, 16): read-only observation of two or more credential
// authorities, deterministic canonicalization, signed state digests, minimal
// divergence witnesses, quarantine, and signer-gated remediation, wired here as
// one whole so that no step of the claimed method exists only as a library.
package reconcile
