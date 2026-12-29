// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// What the administrator of a host does about copies of its private keys: see
// what the host profile allows, write the entry to add, check it, and read the
// receiver key that another host pins. See docs/custody.md.
const keyCopyUsage = `usage:
  trstctl-agent key-copy show  [--profile <host profile>]
  trstctl-agent key-copy entry --names <name,name> --agent <receiving agent> --device <device> --pin sha256:...
  trstctl-agent key-copy check [--profile <host profile>] --names <name,name> --agent <receiving agent> --device <device> [--pin sha256:...]
  trstctl-agent key-copy pin   [--state <agent state folder>]      (on the receiving host)`

func defaultKeyCopyPaths() (profile, state string) {
	if runtime.GOOS == "windows" {
		base := filepath.Join(os.Getenv("ProgramData"), "trstctl-agent")
		return filepath.Join(base, "host-profile.json"), filepath.Join(base, "host-rollbacks")
	}
	return "/etc/trstctl-agent/host-profile.json", "/var/lib/trstctl-agent/host-rollbacks"
}

func keyCopyCommand(out io.Writer, args []string) error {
	if len(args) == 0 {
		return errors.New(keyCopyUsage)
	}
	defaultProfile, defaultState := defaultKeyCopyPaths()
	flags := flag.NewFlagSet("trstctl-agent key-copy "+args[0], flag.ContinueOnError)
	profile := flags.String("profile", defaultProfile, "the host profile of this host (--host-exec-profile)")
	state := flags.String("state", defaultState, "the agent's state folder (--host-rollback-dir)")
	names := flags.String("names", "", "every name of the certificate, separated by commas")
	agentName := flags.String("agent", "", "the name of the agent that receives the copy")
	pin := flags.String("pin", "", "the receiver key of that agent, from \"key-copy pin\" on its host")
	device := flags.String("device", "", "where that agent puts the key, as the preview of the order shows it, such as firewall.example.com:443")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	var wanted []string
	for _, name := range strings.Split(*names, ",") {
		if name = strings.TrimSpace(name); name != "" {
			wanted = append(wanted, name)
		}
	}
	if *pin != "" && !crypto.ValidKeyCopyReceiverPin(*pin) {
		return errors.New("--pin is \"sha256:\" followed by 64 hex digits")
	}
	needsTarget := args[0] == "entry" || args[0] == "check"
	if needsTarget && (len(wanted) == 0 || *agentName == "" || *device == "") {
		return errors.New("--names, --agent and --device are required")
	}
	switch args[0] {
	case "entry":
		if *pin == "" {
			return errors.New("--pin is required: run \"trstctl-agent key-copy pin\" on the receiving agent's host")
		}
		_, err := fmt.Fprintf(out, "Add this under \"key_copies\" in the host profile (a list):\n%s\n", orderedrollout.KeyCopyEntry(wanted, *device, *agentName, *pin))
		return err
	case "show":
		grants, err := relay.LoadKeyCopyGrants(*profile)
		if err != nil {
			return err
		}
		if len(grants) == 0 {
			_, err = fmt.Fprintf(out, "%s allows no copy of a private key.\n", *profile)
			return err
		}
		for _, grant := range grants {
			for _, receiver := range grant.Receivers {
				if _, err := fmt.Fprintf(out, "A key for %s may be copied to agent %s for %s, with the receiver key %s.\n", strings.Join(grant.CertificateNames, ", "), receiver.Agent, grant.Device, receiver.Pin); err != nil {
					return err
				}
			}
		}
		return nil
	case "check":
		grants, err := relay.LoadKeyCopyGrants(*profile)
		if err != nil {
			return err
		}
		if _, err := relay.CheckKeyCopy(grants, relay.KeyCopyWanted{Names: wanted, Agent: *agentName, Pin: *pin, Device: *device}); err != nil {
			return err
		}
		_, err = fmt.Fprintf(out, "Allowed: a key for %s may be copied to agent %s for %s.\n", strings.Join(wanted, ", "), *agentName, *device)
		return err
	case "pin":
		raw, err := os.ReadFile(filepath.Join(*state, relay.ReceiverPinFile)) // #nosec G304 G703 -- the administrator names the state folder (CWE-22)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no receiver key in %s yet; start the agent with --relay-claim once, or name its state folder with --state", *state)
		}
		if err != nil {
			return err
		}
		_, err = fmt.Fprint(out, string(raw))
		return err
	}
	return errors.New(keyCopyUsage)
}
