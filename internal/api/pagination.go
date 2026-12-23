// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"trstctl.com/trstctl/internal/store"
)

// pageParams parses cursor-pagination query parameters, returning the page size
// and the keyset start id.
func (a *API) pageParams(r *http.Request) (limit int, after string, err error) {
	return a.pageParamsUpTo(r, 100)
}

// wholeListPage is the largest page of the lists that the console, a picker or a script
// reads to the end: identities, agents, owners and issuers. With 100 a page, a few readers
// of an estate of 10,000 used up the tenant's requests of a minute.
const wholeListPage = 1000

func (a *API) pageParamsUpTo(r *http.Request, most int) (limit int, after string, err error) {
	limit, err = pageLimitUpTo(r, most)
	if err != nil {
		return 0, "", err
	}
	after = store.ZeroUUID
	if c := r.URL.Query().Get("cursor"); c != "" {
		id, decodeErr := decodeCursor(c)
		if decodeErr != nil {
			return 0, "", errors.New("invalid cursor")
		}
		after = id
	}
	return limit, after, nil
}

// pageLimit parses just the page-size query parameter (1-100, default 20). It is
// shared by handlers that decode their own keyset cursor, such as the certificate
// inventory's composite expiry cursor (SPINE-006).
func pageLimit(r *http.Request) (int, error) { return pageLimitUpTo(r, 100) }

func pageLimitUpTo(r *http.Request, most int) (int, error) {
	limit := 20
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > most {
			return 0, fmt.Errorf("limit must be an integer between 1 and %d", most)
		}
		limit = n
	}
	return limit, nil
}

// searchText reads the q parameter of a list that is searched before it is paged.
func searchText(r *http.Request) (string, error) {
	text := strings.TrimSpace(r.URL.Query().Get("q"))
	if !utf8.ValidString(text) || utf8.RuneCountInString(text) > 256 || strings.ContainsRune(text, 0) {
		return "", errStatus(http.StatusBadRequest, "q must be valid UTF-8, at most 256 characters, without NUL")
	}
	return text, nil
}

// topRows reads the limit of a report that is not paged: how many rows to return, or -1
// for all of them.
func topRows(r *http.Request) (int, error) {
	s := r.URL.Query().Get("limit")
	if s == "" {
		return -1, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, errStatus(http.StatusBadRequest, "limit must be an integer of 0 or more")
	}
	return n, nil
}

// firstRows returns the first limit rows, or all of them for a limit below 0.
func firstRows[T any](rows []T, limit int) []T {
	if limit >= 0 && limit < len(rows) {
		return rows[:limit]
	}
	return rows
}

func encodeCursor(id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(id))
}

func decodeCursor(cursor string) (string, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", err
	}
	if len(decoded) != 36 { // A UUID in canonical text form.
		return "", errors.New("cursor is not a valid id")
	}
	return string(decoded), nil
}
