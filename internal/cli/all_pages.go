// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// largePageLists are the lists whose pages may hold a thousand rows; every other list
// allows a hundred.
var largePageLists = []string{"/api/v1/agents", "/api/v1/identities", "/api/v1/issuers", "/api/v1/owners"}

func (c Command) paged() bool {
	return c.Method == http.MethodGet && !c.RawResponse && slices.Contains(c.Query, "cursor")
}

func largestPage(path string) string {
	if slices.Contains(largePageLists, path) {
		return "1000"
	}
	return "100"
}

// takeAll removes --all from the arguments of a list that is served in pages.
func takeAll(cmd Command, args []string) (rest []string, all bool) {
	if !cmd.paged() {
		return args, false
	}
	for _, arg := range args {
		if arg == "--all" || arg == "--all=true" {
			all = true
			continue
		}
		rest = append(rest, arg)
	}
	return rest, all
}

func nextCursor(body []byte) string {
	var page struct {
		NextCursor string `json:"next_cursor"`
	}
	if json.Unmarshal(body, &page) != nil {
		return ""
	}
	return page.NextCursor
}

// readAllPages follows the cursors of a list and returns one answer that holds the rows of
// every page. Everything else in it, such as counts, is what the first page said.
func readAllPages(query url.Values, get func(url.Values) (int, []byte, error)) (int, []byte, error) {
	status, body, err := get(query)
	if err != nil || status/100 != 2 || nextCursor(body) == "" {
		return status, body, err
	}
	var whole map[string]json.RawMessage
	if err := json.Unmarshal(body, &whole); err != nil {
		return status, body, nil
	}
	rows := map[string][]json.RawMessage{}
	add := func(page map[string]json.RawMessage) {
		for name, value := range page {
			var items []json.RawMessage
			if strings.HasPrefix(strings.TrimSpace(string(value)), "[") && json.Unmarshal(value, &items) == nil {
				rows[name] = append(rows[name], items...)
			}
		}
	}
	add(whole)
	seen := map[string]bool{}
	for cursor := nextCursor(body); cursor != ""; cursor = nextCursor(body) {
		if seen[cursor] {
			return 0, nil, errors.New("the server answered the same page twice; read the list again")
		}
		seen[cursor] = true
		query.Set("cursor", cursor)
		if status, body, err = get(query); err != nil || status/100 != 2 {
			return status, body, err
		}
		page := map[string]json.RawMessage{}
		if err := json.Unmarshal(body, &page); err != nil {
			return 0, nil, fmt.Errorf("read a page of the list: %w", err)
		}
		add(page)
	}
	for name, items := range rows {
		raw, err := json.Marshal(items)
		if err != nil {
			return 0, nil, err
		}
		whole[name] = raw
	}
	whole["next_cursor"] = json.RawMessage(`""`)
	body, err = json.Marshal(whole)
	return status, body, err
}

// sayThereIsMore keeps a first page from passing for the whole list.
func sayThereIsMore(stderr io.Writer, body []byte) {
	if cursor := nextCursor(body); cursor != "" {
		_, _ = fmt.Fprintf(stderr, "This is one page and more rows follow. Read them all with --all, or the next page with --cursor %s\n", certificateTableCell(cursor))
	}
}
