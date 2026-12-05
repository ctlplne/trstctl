// SPDX-License-Identifier: BUSL-1.1

//go:build !race

package server

// raceDetectorOn reports whether this test binary was built with -race.
const raceDetectorOn = false
