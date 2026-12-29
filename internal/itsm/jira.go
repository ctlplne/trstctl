// SPDX-License-Identifier: BUSL-1.1

package itsm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/oneline"
)

type jiraStatus struct {
	Name     string `json:"name"`
	Category struct {
		Key string `json:"key"`
	} `json:"statusCategory"`
}

type jiraIssue struct {
	ID     string `json:"id"`
	Key    string `json:"key"`
	Fields struct {
		Status jiraStatus `json:"status"`
	} `json:"fields"`
}

func (i jiraIssue) record() Record {
	return Record{ID: i.ID, Number: oneline.Text(i.Key, maxNumber), State: oneline.Text(i.Fields.Status.Name, maxState),
		Done: i.Fields.Status.Category.Key == "done"}
}

func (c Conn) api(path string) string {
	return strings.TrimRight(c.BaseURL, "/") + "/rest/api/3" + path
}

// document is a plain text in Atlassian's document format, one paragraph per line.
func document(text string) map[string]any {
	paragraphs := []map[string]any{}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			continue
		}
		paragraphs = append(paragraphs, map[string]any{"type": "paragraph",
			"content": []map[string]string{{"type": "text", "text": line}}})
	}
	return map[string]any{"type": "doc", "version": 1, "content": paragraphs}
}

func (c Conn) openIssue(ctx context.Context, marker string, t Ticket) (Record, error) {
	issueType := strings.TrimSpace(c.IssueType)
	if issueType == "" {
		issueType = "Task"
	}
	fields := map[string]any{
		"project":   map[string]string{"key": c.Project},
		"issuetype": map[string]string{"name": issueType},
		"summary":   OneLine(t.Summary, 250),
		"labels":    []string{marker},
	}
	if t.Description != "" {
		fields["description"] = document(t.Description)
	}
	var raw []byte
	if err := c.call(ctx, http.MethodPost, c.api("/issue"), map[string]any{"fields": fields}, &raw); err != nil {
		return Record{}, err
	}
	// As with ServiceNow, a 2xx without a usable ID is not a reason to create again.
	var created jiraIssue
	_ = json.Unmarshal(raw, &created)
	if !ValidID(created.ID) {
		return Record{}, nil
	}
	return created.record(), nil
}

func (c Conn) findIssues(ctx context.Context, marker string) ([]Record, error) {
	q := url.Values{}
	q.Set("jql", `labels = "`+marker+`"`)
	q.Set("fields", "status")
	q.Set("maxResults", "2")
	var answer struct {
		Issues []jiraIssue `json:"issues"`
	}
	if err := c.call(ctx, http.MethodGet, c.api("/search/jql")+"?"+q.Encode(), nil, &answer); err != nil {
		return nil, err
	}
	out := make([]Record, 0, len(answer.Issues))
	for _, issue := range answer.Issues {
		out = append(out, issue.record())
	}
	return out, nil
}

func (c Conn) readIssue(ctx context.Context, id string) (Record, error) {
	var issue jiraIssue
	if err := c.call(ctx, http.MethodGet, c.api("/issue/"+url.PathEscape(id))+"?fields=status", nil, &issue); err != nil {
		return Record{}, err
	}
	rec := issue.record()
	rec.ID = id
	return rec, nil
}

func (c Conn) commentIssue(ctx context.Context, id, ref, text string) error {
	target := c.api("/issue/" + url.PathEscape(id) + "/comment")
	var existing struct {
		Comments []struct {
			Body any `json:"body"`
		} `json:"comments"`
	}
	if err := c.call(ctx, http.MethodGet, target+"?orderBy=-created&maxResults=50", nil, &existing); err != nil {
		return err
	}
	for _, comment := range existing.Comments {
		if mentions(comment.Body, ref) {
			return nil
		}
	}
	return c.call(ctx, http.MethodPost, target, map[string]any{"body": document(text)}, nil)
}

// mentions looks for ref in the text nodes of a document.
func mentions(node any, ref string) bool {
	switch v := node.(type) {
	case string:
		return strings.Contains(v, ref)
	case []any:
		for _, child := range v {
			if mentions(child, ref) {
				return true
			}
		}
	case map[string]any:
		for _, child := range v {
			if mentions(child, ref) {
				return true
			}
		}
	}
	return false
}

// endIssue writes the notes as a comment and takes the transition that ends the issue.
func (c Conn) endIssue(ctx context.Context, id, notes, wanted string) error {
	target := c.api("/issue/" + url.PathEscape(id) + "/transitions")
	var answer struct {
		Transitions []struct {
			ID   string     `json:"id"`
			Name string     `json:"name"`
			To   jiraStatus `json:"to"`
		} `json:"transitions"`
	}
	if err := c.call(ctx, http.MethodGet, target, nil, &answer); err != nil {
		return err
	}
	chosen := ""
	for _, t := range answer.Transitions {
		switch {
		case wanted != "":
			if strings.EqualFold(t.Name, wanted) || t.ID == wanted {
				chosen = t.ID
			}
		case t.To.Category.Key == "done" && (chosen == "" || strings.EqualFold(t.To.Name, "Done")):
			chosen = t.ID
		}
	}
	if chosen == "" {
		return ErrNoDoneTransition
	}
	ref := "closed " + Marker(c.BaseURL, id+"\x00"+notes)[len("trstctl-"):]
	if err := c.commentIssue(ctx, id, ref, notes+"\n[trstctl "+ref+"]"); err != nil {
		return err
	}
	return c.call(ctx, http.MethodPost, target, map[string]any{"transition": map[string]string{"id": chosen}}, nil)
}

// OneLine fits a text into a one-line field of at most max bytes.
func OneLine(text string, max int) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) <= max {
		return text
	}
	for max > 0 && text[max]&0xC0 == 0x80 {
		max--
	}
	return text[:max]
}
