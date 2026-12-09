// SPDX-License-Identifier: LicenseRef-trstctl-EE

package silo_test

// Load the installed edition's event policies before the lane drill opens its
// protected source. The external test package avoids a silo-to-ee import cycle.
import _ "trstctl.com/trstctl/ee"
