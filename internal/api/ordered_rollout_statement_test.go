// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/orderedrollout"
)

// An approval is bound to the words of an order. Every field of a destination
// has to change those words: a field that does not could be changed by one
// person after another one approved.
func TestEveryFieldOfARolloutDestinationIsApproved(t *testing.T) {
	base := orderedrollout.Target{TargetID: "fw", TargetName: "edge firewall", TargetRevision: "r1", Connector: "paloalto",
		Config: json.RawMessage(`{"endpoint":"https://firewall.example.com","inspection_rule":"inspect-shop"}`), AgentID: "agent", Copy: true}
	statement := func(d orderedrollout.Target) string {
		plan := orderedrollout.Plan{KeyHome: "web", Stages: []orderedrollout.Stage{
			{Mode: orderedrollout.ModeBeside, Destinations: []orderedrollout.Target{d}},
			{Mode: orderedrollout.ModeServe, Destinations: []orderedrollout.Target{{TargetID: "web", TargetName: "web"}}}}}
		return strings.Join(orderedRolloutStatement(plan, "shop", map[string]string{}), "\n")
	}
	said := statement(base)
	for _, want := range []string{"https://firewall.example.com", "inspect-shop"} {
		if !strings.Contains(said, want) {
			t.Errorf("the statement does not name %s:\n%s", want, said)
		}
	}
	fields := reflect.TypeFor[orderedrollout.Target]()
	for i := range fields.NumField() {
		changed := base
		value := reflect.ValueOf(&changed).Elem().Field(i)
		switch {
		case fields.Field(i).Type == reflect.TypeFor[json.RawMessage]():
			value.SetBytes([]byte(`{"endpoint":"https://elsewhere.example"}`))
		case value.Kind() == reflect.String:
			value.SetString(value.String() + "x")
		case value.Kind() == reflect.Bool:
			value.SetBool(!value.Bool())
		case value.Kind() == reflect.Slice:
			value.Set(reflect.ValueOf([]string{"secret://other"}))
		default:
			t.Fatalf("say in this test how to change %s", fields.Field(i).Name)
		}
		if statement(changed) == said {
			t.Errorf("a change of %s leaves the approved words as they were", fields.Field(i).Name)
		}
	}
}

// A cloud store's address is the same for every customer: the words that are
// approved name the account, project or location.
func TestTheApprovedWordsNameWhoseCloudStoreItIs(t *testing.T) {
	for connectorName, config := range map[string]string{
		"aws-acm":                 `{"endpoint":"https://acm.us-east-1.amazonaws.com","region":"us-east-1","access_key_id":"AKIAEXAMPLEACCOUNT"}`,
		"gcp-certificate-manager": `{"endpoint":"https://certificatemanager.googleapis.com","project":"shop-project-7","location":"europe-west1"}`,
	} {
		target := orderedrollout.Target{TargetID: "t", TargetName: "store", Connector: connectorName, Config: json.RawMessage(config)}
		device, err := orderedrollout.CopyDevice(connectorName, target.Config, "")
		if err != nil {
			t.Fatal(err)
		}
		if words := destinationPlace(target); !strings.Contains(words, device) {
			t.Errorf("%s: %q does not name %q", connectorName, words, device)
		}
	}
}
