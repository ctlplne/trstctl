// SPDX-License-Identifier: BUSL-1.1
//go:build !linux && !darwin

package main

import (
	"context"
	"errors"
	"io"
)

func runStandalone(context.Context, []string, io.Writer, io.Writer) error {
	return errors.New("standalone recovery requires a supported Linux or macOS bundle")
}
