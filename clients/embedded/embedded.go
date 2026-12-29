// SPDX-License-Identifier: MPL-2.0

// Package embedded documents and tests the lightweight POSIX enrollment client
// for constrained devices (S8.6). The client itself is C (est_client.c) so it
// runs on devices without a Go runtime; it depends on libc and the OpenSSL
// library. This package carries no Go runtime code.
package embedded
