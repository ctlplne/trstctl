// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/apache"
	"trstctl.com/trstctl/internal/connector/haproxy"
	"trstctl.com/trstctl/internal/connector/nginx"
)

// Exercise real host file operations. A service that wasn't reloaded can
// still pick up the rejected pair on its next start.
func TestLocalActivationRestoresFiles(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range []string{"nginx", "apache", "haproxy"} {
		for _, scenario := range []string{"first-install", "validation", "reload", "success"} {
			t.Run(family+"/"+scenario, func(t *testing.T) {
				dir := t.TempDir()
				root, err := os.OpenRoot(dir)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = root.Close() }()
				cert, key := filepath.Join(dir, "cert"), filepath.Join(dir, "key")
				var c connector.Connector
				var actions []connector.LocalAction
				paths := []string{cert, key}
				action := func(name string) connector.LocalAction {
					return connector.LocalAction{LogicalName: name, Command: exe, PassArgs: true,
						Args: []string{"-test.run=^TestLocalActivationHelper$", "--", dir, family, scenario}}
				}
				switch family {
				case "nginx":
					c, actions = nginx.New(cert, key), []connector.LocalAction{action("nginx")}
				case "apache":
					c, actions = apache.New(cert, key), []connector.LocalAction{action("apachectl")}
				case "haproxy":
					c, actions = haproxy.New(cert, filepath.Join(dir, "config")), []connector.LocalAction{action("haproxy"), action("systemctl")}
					paths = paths[:1]
				}
				ops, err := connector.NewLocalOps(connector.LocalOpsConfig{AllowedRoots: []string{dir}, Actions: actions})
				if err != nil {
					t.Fatal(err)
				}
				if scenario != "first-install" {
					for _, path := range paths {
						if err := root.WriteFile(filepath.Base(path), []byte("previous-"+filepath.Base(path)), 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
				dep := connector.NewDeployment("test", []byte("replacement-cert"), []byte("replacement-key"))
				_, err = connector.Run(context.Background(), c, ops, dep)
				if (err == nil) != (scenario == "success") {
					t.Fatalf("unexpected deployment result: %v", err)
				}
				for _, path := range paths {
					got, err := root.ReadFile(filepath.Base(path))
					if scenario == "first-install" {
						if !errors.Is(err, os.ErrNotExist) {
							t.Errorf("failed first install left %s on disk", filepath.Base(path))
						}
						continue
					}
					want := "previous-" + filepath.Base(path)
					if scenario == "success" {
						want = "replacement-" + filepath.Base(path)
						if family == "haproxy" {
							want += "\nreplacement-key"
						}
					}
					if err != nil || !bytes.Equal(got, []byte(want)) {
						t.Errorf("wrong %s on disk after %s: %v", filepath.Base(path), scenario, err)
					}
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				var files []string
				for _, entry := range entries {
					files = append(files, entry.Name())
				}
				want := []string{"checked"}
				if scenario != "first-install" {
					want = append(want, "cert")
					if family != "haproxy" {
						want = append(want, "key")
					}
				}
				if scenario == "reload" || scenario == "success" {
					want = append(want, "activated")
				}
				slices.Sort(want)
				if !slices.Equal(files, want) {
					t.Errorf("unexpected actions or leftover files: %v, want %v", files, want)
				}
			})
		}
	}
}

func TestLocalActivationHelper(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 {
		return
	}
	args := os.Args[i+1:]
	if len(args) < 4 {
		t.Fatal("missing test action arguments")
	}
	dir, family, scenario := args[0], args[1], args[2]
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	check := args[3] == "-t" || args[3] == "configtest" || args[3] == "-c"
	marker := "activated"
	if check {
		marker = "checked"
	}
	// Neither a refusal before validation nor a partial pair is a pass.
	want := []byte("replacement-cert")
	if family == "haproxy" {
		want = []byte("replacement-cert\nreplacement-key")
	} else if key, err := root.ReadFile("key"); err != nil || !bytes.Equal(key, []byte("replacement-key")) {
		t.Fatal("expected staged key")
	}
	if cert, err := root.ReadFile("cert"); err != nil || !bytes.Equal(cert, want) {
		t.Fatal("expected staged certificate")
	}
	if err := root.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if (check && (scenario == "validation" || scenario == "first-install")) || (!check && scenario == "reload") {
		t.Fatal("fixture rejected operation")
	}
}
