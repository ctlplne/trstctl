// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// takeYes removes --yes from the arguments of a command that asks before it acts.
func takeYes(cmd Command, args []string) ([]string, bool) {
	switch strings.Join(cmd.Name, " ") {
	case "certificates recover-der", singleOperatorSet:
	default:
		return args, false
	}
	rest := slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == "--yes" })
	return rest, len(rest) != len(args)
}

const singleOperatorSet = "tenant single-operator set"

// turnsSingleOperatorOn reports whether the request loosens the approval rule.
func turnsSingleOperatorOn(cmd Command, body []byte) bool {
	var request struct {
		Enabled bool `json:"enabled"`
	}
	return strings.Join(cmd.Name, " ") == singleOperatorSet && json.Unmarshal(body, &request) == nil && request.Enabled
}

// askSingleOperator shows what turning the mode on changes, from the setting's own answer.
func askSingleOperator(w io.Writer, setting []byte) {
	var current struct {
		Kinds []struct {
			Title           string   `json:"title"`
			OthersWhoDecide []string `json:"others_who_decide"`
			YouCanDecide    bool     `json:"you_can_decide"`
		} `json:"kinds"`
	}
	_, _ = fmt.Fprintln(w, "Turning on single-operator mode lets the only person who can decide a kind of request approve their own request of that kind. It applies to everybody in this organization and is recorded.")
	if json.Unmarshal(setting, &current) == nil {
		for _, kind := range current.Kinds {
			switch {
			case !kind.YouCanDecide:
			case len(kind.OthersWhoDecide) == 0:
				_, _ = fmt.Fprintf(w, "  only you can decide today: %s\n", kind.Title)
			default:
				_, _ = fmt.Fprintf(w, "  still needs a second person: %s (also %s)\n", kind.Title, strings.Join(kind.OthersWhoDecide, ", "))
			}
		}
	}
	_, _ = fmt.Fprintln(w, "Nothing changed. To turn it on, run the command again with --yes, and with --reason to record why.")
}

// privateEndpoint is what a recovery answers when an endpoint's name led to a private address.
type privateEndpoint struct {
	Outcome           string `json:"outcome"`
	PrivateAddress    string `json:"private_address"`
	RelayReadPossible bool   `json:"relay_read_possible"`
}

// privateRecovery reports whether a recovery asks to be sent again with one private address
// allowed, and the request that does it.
func privateRecovery(cmd Command, status int, answer []byte) (privateEndpoint, []byte, bool) {
	var found privateEndpoint
	if strings.Join(cmd.Name, " ") != "certificates recover-der" || status/100 != 2 ||
		json.Unmarshal(answer, &found) != nil || found.Outcome != "private_address" {
		return found, nil, false
	}
	address, err := netip.ParseAddr(found.PrivateAddress)
	if err != nil {
		return found, nil, false
	}
	body, err := json.Marshal(map[string]any{"method": "endpoint", "allow_private_endpoint": true,
		"private_egress_cidrs": []string{netip.PrefixFrom(address, address.BitLen()).String()}})
	return found, body, err == nil
}

// askPrivateAddress tells the operator which address the name led to and how to allow it.
func askPrivateAddress(w io.Writer, found privateEndpoint) {
	_, _ = fmt.Fprintf(w, "The endpoint's name leads to the private address %s. To read from exactly this address, run the command again with --yes.\n", found.PrivateAddress)
	if found.RelayReadPossible {
		_, _ = fmt.Fprintln(w, "An agent in that network can read it instead: add a network discovery scan of the endpoint that runs from the agent.")
	}
}
