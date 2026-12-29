// SPDX-License-Identifier: BUSL-1.1

package approvalauthority

import (
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/signing"
)

// Whoever takes over one service of the two-host production example reads what
// that service mounts and nothing else. The authorization secret is for the
// signer and the authority: a control plane that can read it approves its own
// signatures. This makes the example as docs/production.md says to and lists
// what each container sees.
func TestEachServiceOfTheProductionExampleSeesOnlyItsOwnFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the example is for Linux hosts")
	}
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	work := makeProductionExample(t, repo)
	raw := []byte(readFrom(t, repo, "deploy/production/compose.yml"))
	var compose struct {
		Services map[string]struct {
			Profiles []string `yaml:"profiles"`
			Command  []string `yaml:"command"`
			Volumes  []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatal(err)
	}

	allowed := map[string][]string{
		"postgres": under("/run/secrets", "ca.pem", "db-password", "postgres-password", "postgres.crt", "postgres.key", "replication-password"),
		"nats":     under("/etc/nats/tls", "ca.pem", "nats.crt", "nats.key"),
		"signer":   under("/etc/trstctl", "ca.pem", "sign-auth.bin", "signer-kek.bin", "signer.crt", "signer.key"),
		"replica": under("/etc/trstctl", "authority-client/ca.pem", "authority-client/client.crt", "authority-client/client.key",
			"authority-client/peer-pin", "authority-client/settings.env", "backup.key", "ca.pem", "kek.bin", "nats-client.crt",
			"nats-client.key", "nats-event.key", "public.crt", "public.key", "session.secret", "signer-client.crt", "signer-client.key"),
		"authority": under("/var/lib/trstctl-authority", "rules.yaml", "secret/sign-auth.bin", "state/log-key.pem", "state/log-key.pub",
			"tls/authority.crt", "tls/authority.key", "tls/ca.pem", "tls/peer-pin"),
		"balancer": under("/etc/nginx/tls", "ca.pem", "public.crt", "public.key"),
	}
	// app2 runs the replacement signer only while app1 is away.
	hosts := map[string][]string{
		"app1": {"postgres", "nats", "signer", "replica"},
		"app2": {"postgres", "nats", "signer", "replica"},
		"ctl":  {"nats", "authority", "balancer"},
	}
	for host, services := range hosts {
		for _, service := range services {
			var seen []string
			for _, volume := range compose.Services[service].Volumes {
				parts := strings.Split(volume, ":")
				inside, ok := strings.CutPrefix(parts[0], "${SECRETS}")
				if !ok {
					continue
				}
				from := filepath.Join(work, "out", host, inside)
				err := filepath.WalkDir(from, func(file string, entry fs.DirEntry, err error) error {
					if err != nil || entry.IsDir() {
						return err
					}
					relative, err := filepath.Rel(from, file)
					seen = append(seen, path.Join(parts[1], filepath.ToSlash(relative)))
					return err
				})
				if err != nil {
					t.Errorf("%s: %s mounts %s: %v", host, service, parts[0], err)
				}
			}
			slices.Sort(seen)
			if !slices.Equal(seen, allowed[service]) {
				t.Errorf("%s: %s sees\n  %s\nand should see\n  %s", host, service, strings.Join(seen, "\n  "), strings.Join(allowed[service], "\n  "))
			}
		}
	}
	for service := range compose.Services {
		if _, ok := allowed[service]; !ok {
			t.Errorf("service %s has no list of the files it may see", service)
		}
	}
	// Every file that a service is told to read is one that it sees.
	settings := func(name string) string { return readFrom(t, work, "out/app1/"+name) }
	read := func(name string) string { return readFrom(t, repo, "deploy/production/"+name) }
	told := map[string]string{
		"postgres": read("postgres-entrypoint.sh"),
		"nats":     read("nats.conf"),
		"signer":   strings.Join(compose.Services["signer"].Command, "\n"),
		"replica":  settings("replica.env") + settings("replica/authority-client/settings.env"),
		"balancer": read("load-balancer.conf"),
	}
	for service, text := range told {
		folder := path.Dir(allowed[service][0])
		if service == "replica" {
			folder = "/etc/trstctl"
		}
		named := regexp.MustCompile(regexp.QuoteMeta(folder)+`/[A-Za-z0-9._/-]+`).FindAllString(text, -1)
		if len(named) == 0 {
			t.Errorf("%s: no file under %s is named", service, folder)
		}
		for _, file := range named {
			if !slices.Contains(allowed[service], file) {
				t.Errorf("%s is told to read %s, which it does not see", service, file)
			}
		}
	}
}

func under(folder string, names ...string) []string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = path.Join(folder, name)
	}
	return out
}

// makeProductionExample runs make-secrets.sh, "trstctl-authority init" and the
// copy commands that the guide prints, and returns the folder that holds out/.
func makeProductionExample(t *testing.T, repo string) string {
	t.Helper()
	work := t.TempDir()
	script := exec.Command("sh")
	script.Stdin = strings.NewReader(readFrom(t, repo, "deploy/production/make-secrets.sh"))
	script.Dir = work
	script.Env = append(os.Environ(), "APP1=app1.example.internal", "APP2=app2.example.internal", "CTL=ctl.example.internal", "PUBLIC=pki.example.com")
	if out, err := script.CombinedOutput(); err != nil {
		t.Fatalf("make-secrets.sh: %v\n%s", err, out)
	}
	authority := filepath.Join(work, "out/ctl/authority")
	if err := Init(InitOptions{Dir: authority, Address: "ctl.example.internal:9450", Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	authorizer, err := signing.LoadOrCreateAuthorizer(filepath.Join(authority, SecretFile))
	if err != nil {
		t.Fatal(err)
	}
	authorizer.Destroy()
	_, rest, ok := strings.Cut(readFrom(t, repo, "docs/production.md"), "\nfor host in app1 app2; do\n")
	commands, _, ok2 := strings.Cut(rest, "\n```")
	if !ok || !ok2 {
		t.Fatal("the guide's copy commands were not found")
	}
	copyIt := exec.Command("sh")
	copyIt.Stdin = strings.NewReader("set -e\nfor host in app1 app2; do\n" + commands)
	copyIt.Dir = work
	if out, err := copyIt.CombinedOutput(); err != nil {
		t.Fatalf("the guide's copy commands: %v\n%s", err, out)
	}
	return work
}

func readFrom(t *testing.T, folder, name string) string {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS(folder), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
