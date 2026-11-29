// SPDX-License-Identifier: BUSL-1.1
package accessrules

import (
	"errors"
	"slices"
	"testing"
	"unicode/utf8"
)

// TestNetDeviceOperationsA270: a device command's first word names the
// operations it abbreviates, so an abbreviation cannot slip past a rule;
// read-only commands name nothing; every line of a multi-line exec counts;
// a rule for the netdevice protocol takes only device operations.
func TestNetDeviceOperationsA270(t *testing.T) {
	for raw, want := range map[string][]string{
		"show running-config":                {},
		"sh run | include username":          {"shutdown"},
		"show configuration | display set":   {},
		"get system status":                  {},
		"write memory":                       {"write"},
		"wr":                                 {"write"},
		"conf t":                             {"configure"},
		"co":                                 {"commit", "configure", "copy"},
		"do write memory":                    {"write"},
		"show version\nreload in 5":          {"reload"},
		"request system reboot":              {"request"},
		"execute reboot":                     {"execute"},
		"save sys config":                    {"save"},
		"Configure Terminal":                 {"configure"},
		"start shell":                        {"start"},
		"copy running-config startup-config": {"copy"},
		"modify auth user ops password secret-pw": {"modify"},
	} {
		got, err := NetDeviceOperations([]byte(raw))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("NetDeviceOperations(%q) = %v %v, want %v", raw, got, err, want)
		}
	}
	if _, err := NetDeviceOperations([]byte("write\x00memory")); !errors.Is(err, ErrUninspectable) {
		t.Fatal("a NUL byte was inspected")
	}
	if _, err := NetDeviceOperations([]byte("wr\x1b[A")); !errors.Is(err, ErrUninspectable) {
		t.Fatal("a control sequence was inspected")
	}
	rules, err := CanonicalRules([]Rule{{ID: "6f1f1b8e-5b0e-4b8e-9e27-0b0d5f6b1a01", Name: "No saves", Enabled: true, Protocol: "netdevice", Operations: []string{"WRITE", "reload"}, Effect: EffectBlock}})
	if err != nil || len(rules) != 1 || !slices.Equal(rules[0].Operations, []string{"reload", "write"}) {
		t.Fatalf("netdevice rule = %+v %v", rules, err)
	}
	if _, err := CanonicalRules([]Rule{{ID: "6f1f1b8e-5b0e-4b8e-9e27-0b0d5f6b1a02", Name: "Shell verb", Enabled: true, Protocol: "netdevice", Operations: []string{"rm"}, Effect: EffectBlock}}); err == nil {
		t.Fatal("a shell operation was accepted for the netdevice protocol")
	}
}

func TestNetDeviceOperationsValidatesWholeCommand(t *testing.T) {
	for raw, want := range map[string][]string{
		"show version\rreload in 5":    {"reload"},
		"show version\r\nwrite memory": {"write"},
		"show version\ncommit":         {"commit"},
	} {
		got, err := NetDeviceOperations([]byte(raw))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("operations for %q = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"show version\x15", "show version\x7f", "show\x08 version",
		"show\tversion", "show version\x1b[A", "show version\x03",
	} {
		if _, err := NetDeviceOperations([]byte(raw)); !errors.Is(err, ErrUninspectable) {
			t.Errorf("control in %q was inspected: %v", raw, err)
		}
	}
}

func TestNetDeviceOperationsClassifiesDeviceNavigationAndExtensions(t *testing.T) {
	for raw, want := range map[string][]string{
		"top set system host-name edge":        {"set"},
		"up 2 delete interfaces ge-0/0/0":      {"delete"},
		"exit commit":                          {"commit"},
		"show configuration | save config.txt": {"save"},
		"tclsh":                                {"tclsh"},
		"guestshell":                           {"guestshell"},
		"python3":                              {"python3"},
		"shutdown":                             {"shutdown"},
		"deactivate interfaces ge-0/0/0":       {"deactivate"},
	} {
		got, err := NetDeviceOperations([]byte(raw))
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("operations for %q = %v, %v; want %v", raw, got, err, want)
		}
	}
	for _, raw := range []string{"system services ssh", "unknown command", "s", "show version | custom-filter", "show version; reload"} {
		if _, err := NetDeviceOperations([]byte(raw)); !errors.Is(err, ErrUninspectable) {
			t.Errorf("unknown device verb %q was treated as inspectable: %v", raw, err)
		}
	}
}

func FuzzNetDeviceOperationsPreservesCommandBoundaries(f *testing.F) {
	for _, seed := range []string{"show version", "show version\rwrite memory", "do commit\nreload", "show\x15 version"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		operations, err := NetDeviceOperations(raw)
		if err != nil {
			if !errors.Is(err, ErrUninspectable) {
				t.Fatalf("unexpected classification error: %v", err)
			}
			return
		}
		if len(raw) > MaxSSHCommandBytes || !utf8.Valid(raw) {
			t.Fatal("uninspectable command was classified")
		}
		for _, c := range raw {
			if (c < 0x20 && c != '\r' && c != '\n') || c == 0x7f {
				t.Fatal("command with unsupported control was classified")
			}
		}
		if !slices.IsSorted(operations) {
			t.Fatalf("operations are not sorted: %v", operations)
		}
		for i, operation := range operations {
			if !slices.Contains(netDeviceOperationNames, operation) || i > 0 && operation == operations[i-1] {
				t.Fatalf("unexpected operation list: %v", operations)
			}
		}
	})
}
