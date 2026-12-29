// SPDX-License-Identifier: BUSL-1.1

// Package recordset keeps a change of one value in a DNS record set true on services
// that write a whole set with no condition on what it held.
package recordset

import "errors"

// attempts bounds how often a change is made again after another writer undid it.
const attempts = 3

// ErrContested means that another writer kept changing the record set.
var ErrContested = errors.New("dns: another client keeps changing this record set; try again")

// Settle makes a change and reads the set again until it holds. change reads the
// set, adds or removes its value and writes it; holds reads the set and says whether
// the value is there, or gone, as intended. holds answers true where the set cannot
// be read, so that a credential that may only write still works.
//
// This repairs a change of ours that another writer overwrote. It cannot bring back
// a value that another writer added between our read and our write.
func Settle(change func() error, holds func() (bool, error)) error {
	for range attempts {
		if err := change(); err != nil {
			return err
		}
		ok, err := holds()
		if err != nil || ok {
			return err
		}
	}
	return ErrContested
}
