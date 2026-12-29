// SPDX-License-Identifier: BUSL-1.1

package dynsecret

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// AWSSecretChange is one write of a secret or parameter that CloudTrail recorded.
type AWSSecretChange struct {
	Actor           string
	EventName       string
	SourceIPAddress string
	At              time.Time
}

// awsSecretChangePages bounds the search for who wrote one name among the account's writes.
const awsSecretChangePages = 4

var awsSecretWrites = map[string]bool{"PutSecretValue": true, "UpdateSecret": true, "CreateSecret": true,
	"RestoreSecret": true, "PutParameter": true}

// LastSecretChange returns the newest write of name that CloudTrail holds in the window.
// source is the service's event source. CloudTrail delivers events some minutes late, so
// none found does not mean that nobody wrote.
func (c *AWSHoneyCloudTrail) LastSecretChange(ctx context.Context, source, name string, start, end time.Time) (AWSSecretChange, bool, error) {
	if source == "" || name == "" || !start.Before(end) {
		return AWSSecretChange{}, false, errors.New("aws secret changes: a source, a name and a window are required")
	}
	var newest AWSSecretChange
	next := ""
	for page := 0; page < awsSecretChangePages; page++ {
		raw, err := c.lookup(ctx, "EventSource", source, start, end, next)
		if err != nil {
			return AWSSecretChange{}, false, err
		}
		var out struct {
			Events []struct {
				CloudTrail string `json:"CloudTrailEvent"`
			} `json:"Events"`
			NextToken string `json:"NextToken"`
		}
		err = json.Unmarshal(raw, &out)
		secret.Wipe(raw)
		if err != nil {
			return AWSSecretChange{}, false, errors.New("aws secret changes: malformed CloudTrail page")
		}
		for _, item := range out.Events {
			if change, ok := secretChange(item.CloudTrail, name); ok && change.At.After(newest.At) {
				newest = change
			}
		}
		if out.NextToken == "" || out.NextToken == next {
			break
		}
		next = out.NextToken
	}
	return newest, !newest.At.IsZero(), nil
}

func secretChange(record, name string) (AWSSecretChange, bool) {
	var event struct {
		EventName       string `json:"eventName"`
		EventTime       string `json:"eventTime"`
		SourceIPAddress string `json:"sourceIPAddress"`
		ErrorCode       string `json:"errorCode"`
		UserIdentity    struct {
			ARN string `json:"arn"`
		} `json:"userIdentity"`
		Request struct {
			SecretID string `json:"secretId"`
			Name     string `json:"name"`
		} `json:"requestParameters"`
	}
	if json.Unmarshal([]byte(record), &event) != nil || !awsSecretWrites[event.EventName] || event.ErrorCode != "" {
		return AWSSecretChange{}, false
	}
	named := event.Request.SecretID
	if named == "" {
		named = event.Request.Name
	}
	// A secret may be named by its ARN, which ends in the name and six random characters.
	if _, tail, isARN := strings.Cut(named, ":secret:"); isARN && len(tail) > 7 {
		named = tail[:len(tail)-7]
	}
	if strings.TrimPrefix(named, "/") != strings.TrimPrefix(name, "/") {
		return AWSSecretChange{}, false
	}
	at, err := time.Parse(time.RFC3339, event.EventTime)
	if err != nil {
		return AWSSecretChange{}, false
	}
	return AWSSecretChange{Actor: boundedAWSHoneyText(event.UserIdentity.ARN, 256), EventName: event.EventName,
		SourceIPAddress: boundedAWSHoneyText(event.SourceIPAddress, 128), At: at}, true
}
