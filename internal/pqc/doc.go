// SPDX-License-Identifier: BUSL-1.1

// Package pqc implements post-quantum and hybrid signatures plus ML-KEM key
// encapsulation behind the AN-3 boundary. It is the only package that imports
// the post-quantum crypto library (github.com/cloudflare/circl), so callers
// link that dependency only if they explicitly use this package, keeping their
// dependency surface minimal.
//
// FIPS builds: ML-KEM-768 and ML-KEM-1024 run on the Go standard library
// through internal/crypto, inside the Go Cryptographic Module, and stay
// available while the module is active. Everything this package runs on CIRCL
// (ML-DSA, SLH-DSA, the hybrid signature, ML-KEM-512, and ML-KEM keys held in
// CIRCL's expanded form) is outside the module and is refused while it is
// active.
package pqc
