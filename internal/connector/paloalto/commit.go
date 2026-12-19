// SPDX-License-Identifier: BUSL-1.1

package paloalto

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// The candidate certificate may exist while the firewall still uses the old
// binding. Only a successful job and a separate active read can confirm it.
type commitEnvelope struct {
	XMLName xml.Name `xml:"response"`
	Status  string   `xml:"status,attr"`
	Message string   `xml:"msg"`
	Jobs    []struct {
		Text   string `xml:",chardata"`
		ID     string `xml:"id"`
		Status string `xml:"status"`
		Result string `xml:"result"`
	} `xml:"result>job"`
}

func commitJobID(body []byte) (string, error) {
	var ack commitEnvelope
	if xml.Unmarshal(body, &ack) != nil || ack.Status != "success" {
		return "", errors.New("paloalto: invalid commit response")
	}
	if len(ack.Jobs) == 0 && strings.TrimSpace(ack.Message) == "There are no changes to commit." {
		return "", nil
	}
	if len(ack.Jobs) != 1 {
		return "", errors.New("paloalto: expected one commit job")
	}
	id := strings.TrimSpace(ack.Jobs[0].Text)
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != id {
		return "", errors.New("paloalto: invalid commit job ID")
	}
	return id, nil
}

func (c *Connector) awaitCommit(ctx context.Context, sb connector.Sandbox, id string) error {
	q := url.Values{}
	q.Set("type", "op")
	q.Set("cmd", "<show><jobs><id>"+id+"</id></jobs></show>")
	for attempt := 0; attempt < 120; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		body, err := c.api(ctx, sb, q)
		if err != nil {
			return fmt.Errorf("paloalto: poll commit job %s: %w", id, err)
		}
		var reply commitEnvelope
		err = xml.Unmarshal(body, &reply)
		secret.Wipe(body)
		if err != nil || reply.Status != "success" || len(reply.Jobs) != 1 || strings.TrimSpace(reply.Jobs[0].ID) != id {
			return fmt.Errorf("paloalto: invalid response for commit job %s", id)
		}
		job := reply.Jobs[0]
		status, result := strings.TrimSpace(job.Status), strings.TrimSpace(job.Result)
		if status == "FIN" && result == "OK" {
			return nil
		}
		if (status != "ACT" && status != "PEND" && status != "QUE") || (result != "" && result != "PEND") {
			return fmt.Errorf("paloalto: commit job %s did not succeed (details redacted)", id)
		}
	}
	return fmt.Errorf("paloalto: commit job %s did not finish within the polling limit", id)
}

func activeProfileCertificate(body []byte, profile string) (string, error) {
	var resp struct {
		XMLName xml.Name `xml:"response"`
		Status  string   `xml:"status,attr"`
		Entries []struct {
			Name         string   `xml:"name,attr"`
			Certificates []string `xml:"certificate"`
		} `xml:"result>entry"`
	}
	if xml.Unmarshal(body, &resp) != nil || resp.Status != "success" || len(resp.Entries) > 1 {
		return "", errors.New("paloalto: invalid active profile response")
	}
	if len(resp.Entries) == 0 {
		return "", nil
	}
	entry := resp.Entries[0]
	if entry.Name != profile || len(entry.Certificates) > 1 {
		return "", errors.New("paloalto: ambiguous active profile response")
	}
	if len(entry.Certificates) == 0 {
		return "", nil
	}
	return strings.TrimSpace(entry.Certificates[0]), nil
}
