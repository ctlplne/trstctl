// SPDX-License-Identifier: BUSL-1.1

//go:build !unix

package connector

// administratorOnly is not judged here: a link that the profile does not name is
// taken as one that any account could have made.
func administratorOnly(string) bool { return false }
