// SPDX-License-Identifier: LicenseRef-trstctl-EE

//go:build !race

package estate

// raceDetectorOn reports whether this test binary was built with -race.
const raceDetectorOn = false
