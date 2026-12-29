// SPDX-License-Identifier: BUSL-1.1

package server

import "trstctl.com/trstctl/internal/tenantnames"

// platformNames is the one answer to "which DNS names may the built-in issuing CA certify for
// this tenant": the settings file together with a second, injected source, if there is one.
func platformNames(file tenantnames.Grants, recorded tenantnames.Source) tenantnames.Book {
	book := tenantnames.Book{File: file}
	if recorded != nil {
		book.Records = recorded
	}
	return book
}
