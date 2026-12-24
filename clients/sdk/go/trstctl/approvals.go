// SPDX-License-Identifier: MPL-2.0

package trstctl

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"time"
)

// ApprovalRequest is a change that waits for a second person to approve it.
type ApprovalRequest struct {
	ID               string `json:"id"`
	ResourceKind     string `json:"resource_kind"`
	ResourceName     string `json:"resource_name,omitempty"`
	Action           string `json:"action"`
	Requester        string `json:"requester"`
	Status           string `json:"status"`
	ApprovalCount    int    `json:"approval_count"`
	RequiredApproval int    `json:"required_approvals"`
	CreatedAt        string `json:"created_at,omitempty"`
	ExpiresAt        string `json:"expires_at,omitempty"`
}

// ApprovalListOptions are the cursor knobs plus the status filter ("pending"
// lists the requests that still wait for a decision).
type ApprovalListOptions struct {
	ListOptions
	Status string
}

func (o ApprovalListOptions) query() url.Values {
	q := o.ListOptions.query()
	if o.Status != "" {
		q.Set("status", o.Status)
	}
	return q
}

// ListApprovalRequests returns one page of approval requests
// (GET /api/v1/approval-requests).
func (c *Client) ListApprovalRequests(ctx context.Context, opts ApprovalListOptions) (*Page[ApprovalRequest], error) {
	var out Page[ApprovalRequest]
	if err := c.do(ctx, http.MethodGet, "/api/v1/approval-requests", requestOptions{query: opts.query()}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WaitForApproval returns once the request is no longer pending. Repeat the
// held change afterwards with its original Idempotency-Key, never a new one.
// It stops with an error when ctx ends or the request is still pending after
// timeout. interval is the pause between checks.
func (c *Client) WaitForApproval(ctx context.Context, requestID string, timeout, interval time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		pending, err := c.approvalPending(ctx, requestID)
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("trstctl: approval request %s is still pending after %s", requestID, timeout)
			}
			return err
		}
		if !pending {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("trstctl: approval request %s is still pending after %s", requestID, timeout)
		case <-time.After(interval):
		}
	}
}

func (c *Client) approvalPending(ctx context.Context, requestID string) (bool, error) {
	it := newIterator(ListOptions{Limit: 100}, func(ctx context.Context, o ListOptions) (*Page[ApprovalRequest], error) {
		return c.ListApprovalRequests(ctx, ApprovalListOptions{ListOptions: o, Status: "pending"})
	})
	for it.Next(ctx) {
		if it.Value().ID == requestID {
			return true, nil
		}
	}
	return false, it.Err()
}
