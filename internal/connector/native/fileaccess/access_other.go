// SPDX-License-Identifier: BUSL-1.1

//go:build !unix

package fileaccess

import (
	"errors"
	"os"
)

// Windows and WebAssembly files take their access from the directory and the private-file rule
// that the writer applies.
type owner struct{}

func ownerOf(*os.File, os.FileInfo) (owner, error) { return owner{}, nil }

// Check has nothing to check here.
func (a Access) Check() error { return nil }

// Apply leaves the staged file as the writer secured it.
func (a Access) Apply(*os.File) error { return nil }

// Combine joins errors; there are no owner problems to merge here.
func Combine(problems []error) error { return errors.Join(problems...) }
