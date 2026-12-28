// SPDX-License-Identifier: LicenseRef-trstctl-EE

package device

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/f5"
)

// unit is one BIG-IP as one job sees it.
type unit struct {
	c      *f5.Connector
	sb     connector.Sandbox
	report *connector.HSMReport
	bash   bool

	name, model, version string
	active               bool
}

// refusal is a stop with words for a person. Nothing that the words do not name
// was changed.
type refusal string

func (r refusal) Error() string { return string(r) }

func refusef(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

func (u *unit) label() string {
	if u.name != "" {
		return u.name
	}
	return u.c.Host()
}

// get reads one resource. found is false for 404.
func (u *unit) get(ctx context.Context, path string, into any) (found bool, err error) {
	status, body, err := u.c.Call(ctx, u.sb, http.MethodGet, path, nil)
	switch {
	case err != nil:
		return false, fmt.Errorf("appliancehsm: read %s on %s: %w", path, u.label(), err)
	case status == http.StatusNotFound:
		return false, nil
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return false, refusef("the account may not read %s on %s", path, u.label())
	case status != http.StatusOK:
		return false, fmt.Errorf("appliancehsm: read %s on %s: status %d", path, u.label(), status)
	}
	if into != nil {
		if err := json.Unmarshal(body, into); err != nil {
			return false, fmt.Errorf("appliancehsm: the answer of %s on %s is not understood", path, u.label())
		}
	}
	return true, nil
}

// post sends a change and reports only its status.
func (u *unit) post(ctx context.Context, path string, payload any) (int, error) {
	status, _, err := u.c.Call(ctx, u.sb, http.MethodPost, path, payload)
	return status, err
}

// commandWords is everything that a command on a device may consist of.
var commandWords = regexp.MustCompile(`^[A-Za-z0-9_./ -]+$`)

var errNoCommands = errors.New("appliancehsm: the destination does not allow commands on the device")

// run runs one command on the device's command line, only where the
// administrator allowed that for the destination. The line is built here from
// fixed words and checked names, never from a text of a person.
//
// The shape of the request is the one F5's own tools use (the bigip_command
// module of F5Networks/f5-ansible, and f5/bigip/tm/util in
// F5Networks/f5-common-python).
func (u *unit) run(ctx context.Context, line string) (string, error) {
	if !u.bash {
		return "", errNoCommands
	}
	if !commandWords.MatchString(line) {
		return "", fmt.Errorf("appliancehsm: refusing to run a command with unexpected characters")
	}
	if u.report != nil {
		u.report.Commands = append(u.report.Commands, u.label()+": "+line)
	}
	status, body, err := u.c.Call(ctx, u.sb, http.MethodPost, "/mgmt/tm/util/bash",
		map[string]string{"command": "run", "utilCmdArgs": "-c '" + line + "'"})
	switch {
	case err != nil:
		return "", fmt.Errorf("appliancehsm: run a command on %s: %w", u.label(), err)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "", refusef("the account may not run commands on %s: it needs the Administrator role with access to the advanced shell", u.label())
	case status != http.StatusOK:
		return "", fmt.Errorf("appliancehsm: run a command on %s: status %d", u.label(), status)
	}
	var answer struct {
		Result string `json:"commandResult"`
	}
	if len(body) > 0 && json.Unmarshal(body, &answer) != nil {
		return "", fmt.Errorf("appliancehsm: the answer of a command on %s is not understood", u.label())
	}
	return answer.Result, nil
}

// identify reads what the unit says about itself.
func (u *unit) identify(ctx context.Context) error {
	var devices struct {
		Items []struct {
			Name          string `json:"name"`
			SelfDevice    any    `json:"selfDevice"`
			FailoverState string `json:"failoverState"`
			MarketingName string `json:"marketingName"`
			Version       string `json:"version"`
		} `json:"items"`
	}
	if _, err := u.get(ctx, "/mgmt/tm/cm/device", &devices); err != nil {
		return err
	}
	for _, d := range devices.Items {
		if fmt.Sprint(d.SelfDevice) != "true" {
			continue
		}
		u.name, u.model, u.version = d.Name, d.MarketingName, d.Version
		u.active = strings.EqualFold(d.FailoverState, "active")
		return nil
	}
	return refusef("%s does not say which of its devices it is", u.c.Host())
}

// keyObject is what the device says of one key object.
type keyObject struct {
	SecurityType string `json:"securityType"`
	KeyType      string `json:"keyType"`
}

func fileName(object string) string {
	name := strings.TrimPrefix(object, "/Common/")
	if strings.HasPrefix(name, "/") {
		return strings.ReplaceAll(name, "/", "~")
	}
	return "~Common~" + name
}

func (u *unit) key(ctx context.Context, object string) (keyObject, bool, error) {
	var k keyObject
	found, err := u.get(ctx, "/mgmt/tm/sys/file/ssl-key/"+fileName(object), &k)
	return k, found, err
}

// securityWord is F5's word for a key in the HSM of this kind.
func securityWord(storage string) string {
	if storage == connector.KeyStorageOnboardHSM {
		return "fips"
	}
	return "nethsm"
}

var (
	keyIDLine  = regexp.MustCompile(`(?m)^\s*key-id\s+([0-9A-Za-z]{8,64})\s*$`)
	cardIDLine = regexp.MustCompile(`(?m)^([0-9a-f]{32})\s+\d+\s*\n\s+(\S+)\s*$`)
)

// keyID reads the identifier of a key; empty where commands are not allowed.
func (u *unit) keyID(ctx context.Context, object string) (string, error) {
	out, err := u.run(ctx, "tmsh list sys crypto key "+object)
	if errors.Is(err, errNoCommands) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if m := keyIDLine.FindStringSubmatch(out); m != nil {
		return m[1], nil
	}
	return "", nil
}

// card lists the keys in the onboard card: ID to object name.
func (u *unit) card(ctx context.Context) (map[string]string, error) {
	out, err := u.run(ctx, "tmsh show sys crypto fips key")
	if err != nil {
		return nil, err
	}
	if !strings.Contains(out, "=== private keys") {
		return nil, refusef("%s did not list the keys of its FIPS card", u.label())
	}
	keys := map[string]string{}
	for _, m := range cardIDLine.FindAllStringSubmatch(out, -1) {
		keys[m[1]] = strings.TrimPrefix(m[2], "/Common/")
	}
	return keys, nil
}

var userKeys = regexp.MustCompile(`(?m)^(TotalUserKeys|AvailableUserKeys):\s+(\d+)`)

// fill says how full the onboard card is, or that this was not read.
func (u *unit) fill(ctx context.Context) string {
	out, err := u.run(ctx, "tmsh run util fips-util info")
	if err != nil {
		return "how full the card is: not read"
	}
	counts := map[string]int{}
	for _, m := range userKeys.FindAllStringSubmatch(out, -1) {
		counts[m[1]], _ = strconv.Atoi(m[2])
	}
	if len(counts) != 2 {
		return "how full the card is: not read"
	}
	return fmt.Sprintf("room for %d more keys of %d", counts["AvailableUserKeys"], counts["TotalUserKeys"])
}

// ready checks that the device has the HSM that the destination names, and no
// other kind beside it.
func (u *unit) ready(ctx context.Context, row Row, partition string) error {
	var external struct {
		Items []struct {
			Vendor string `json:"vendor"`
		} `json:"items"`
	}
	if _, err := u.get(ctx, "/mgmt/tm/sys/crypto/fips/external-hsm", &external); err != nil {
		return err
	}
	if row.Storage == connector.KeyStorageOnboardHSM {
		if len(external.Items) > 0 {
			return refusef("%s is set up for a network HSM, and F5 does not support the onboard card beside one (%s)", u.label(), pageNetSet)
		}
		return nil
	}
	if len(external.Items) != 1 {
		return refusef("%s has no network HSM set up (sys crypto fips external-hsm), or more than one (%s)", u.label(), row.Page)
	}
	if got := external.Items[0].Vendor; got != row.DeviceVendor && got != "auto" {
		return refusef("%s is set up for a network HSM of vendor %q, which is not %s", u.label(), got, row.Name)
	}
	if partition == "" {
		return nil
	}
	var partitions struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	if _, err := u.get(ctx, "/mgmt/tm/sys/crypto/fips/nethsm-partition", &partitions); err != nil {
		return err
	}
	for _, p := range partitions.Items {
		if p.Name == partition {
			return nil
		}
	}
	return refusef("%s has no network HSM partition named %s", u.label(), partition)
}

func (u *unit) inSync(ctx context.Context) (bool, error) {
	var stats struct {
		Entries map[string]struct {
			Nested struct {
				Entries struct {
					Status struct {
						Description string `json:"description"`
					} `json:"status"`
				} `json:"entries"`
			} `json:"nestedStats"`
		} `json:"entries"`
	}
	if _, err := u.get(ctx, "/mgmt/tm/cm/sync-status", &stats); err != nil {
		return false, err
	}
	for _, e := range stats.Entries {
		return e.Nested.Entries.Status.Description == "In Sync", nil
	}
	return false, refusef("%s did not say whether its device group is in sync", u.label())
}

// requireInSync stops before a change while another change waits on the unit,
// so that a later sync carries nothing but ours.
func (u *unit) requireInSync(ctx context.Context) error {
	ok, err := u.inSync(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return refusef("changes are waiting to be synchronized on %s. trstctl pushes nobody else's changes: synchronize the device group, "+
			"then try again", u.label())
	}
	return nil
}

func (u *unit) autoSync(ctx context.Context, group string) (bool, error) {
	var g struct {
		AutoSync string `json:"autoSync"`
		Type     string `json:"type"`
	}
	found, err := u.get(ctx, "/mgmt/tm/cm/device-group/~Common~"+group, &g)
	if err != nil {
		return false, err
	}
	if !found || g.Type != "sync-failover" {
		return false, refusef("%s has no sync-failover device group named %s", u.label(), group)
	}
	return g.AutoSync == "enabled", nil
}

// syncWait is how often and how long an automatic synchronization is waited for.
var syncWait = struct {
	step  time.Duration
	tries int
}{time.Second, 60}

// share brings a change of this unit to the other one: with automatic sync it
// waits for the device group, with manual sync it pushes to the group. The
// group was in sync before the change.
func (u *unit) share(ctx context.Context, group string) error {
	auto, err := u.autoSync(ctx, group)
	if err != nil {
		return err
	}
	if !auto {
		status, err := u.post(ctx, "/mgmt/tm/cm", map[string]string{"command": "run", "utilCmdArgs": "config-sync to-group " + group})
		if err != nil || status != http.StatusOK {
			return refusef("%s did not synchronize its change to the device group %s", u.label(), group)
		}
	}
	for try := 0; try < syncWait.tries; try++ {
		ok, err := u.inSync(ctx)
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(syncWait.step):
		}
	}
	return refusef("the device group %s did not come into sync after the change on %s", group, u.label())
}

// referencedBy names what on the unit still uses a key, or returns "".
func (u *unit) referencedBy(ctx context.Context, key string) (string, error) {
	want := strings.TrimPrefix(key, "/Common/")
	for _, kind := range []string{"ltm/profile/client-ssl", "ltm/profile/server-ssl", "ltm/monitor/https"} {
		var list struct {
			Items []struct {
				Name  string `json:"name"`
				Key   string `json:"key"`
				Chain []struct {
					Key string `json:"key"`
				} `json:"certKeyChain"`
			} `json:"items"`
		}
		if _, err := u.get(ctx, "/mgmt/tm/"+kind, &list); err != nil {
			return "", err
		}
		for _, item := range list.Items {
			keys := []string{item.Key}
			for _, c := range item.Chain {
				keys = append(keys, c.Key)
			}
			if slices.ContainsFunc(keys, func(k string) bool { return strings.TrimPrefix(k, "/Common/") == want }) {
				return kind[strings.LastIndex(kind, "/")+1:] + " " + item.Name, nil
			}
		}
	}
	return "", nil
}

// remove deletes one object. An object that is not there counts as removed.
func (u *unit) remove(ctx context.Context, path string) error {
	status, _, err := u.c.Call(ctx, u.sb, http.MethodDelete, path, nil)
	switch {
	case err != nil:
		return fmt.Errorf("appliancehsm: remove on %s: %w", u.label(), err)
	case status == http.StatusNotFound || status/100 == 2:
		return nil
	}
	return refusef("%s did not remove an object (status %d)", u.label(), status)
}
