// SPDX-License-Identifier: BUSL-1.1

package connector

import "errors"

// ErrSaveUnconfirmed means the device may already be serving the change. The
// operator must check both the running configuration and startup before retry.
var ErrSaveUnconfirmed = errors.New("configuration save not confirmed")

// ErrSaveBlocked means the preflight could not confirm a clean starting state.
var ErrSaveBlocked = errors.New("cannot establish a clean configuration for saving")
