// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

var (
	namedCommand = regexp.MustCompile(`(?m)\btrstctl-cli((?:[ \t]+[^\s\x60"'|;)&]+)+)`)
	commandWord  = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	serverWords  = regexp.MustCompile(`(?:^|[^\w-])trstctl[ \t]+([a-z][a-z-]*)[ \t]+([a-z][a-z0-9-]*)`)
	serverArgv   = regexp.MustCompile(`"trstctl", "([a-z][a-z-]*)", "([a-z-][a-zA-Z0-9-]*)"`)
	serverSwitch = regexp.MustCompile(`args\[0\] [!=]= "([a-z-]+)"`)
	localCommand = regexp.MustCompile(`hasPrefix\(rest, \[\]string\{([^}]+)\}\)`)
	markdownCode = regexp.MustCompile("(?s)```.*?```|`[^`]+`")
)

// cliCommands returns every command, and every group of commands, by its words.
func cliCommands(t *testing.T) (complete, groups map[string]bool) {
	t.Helper()
	complete, groups = map[string]bool{}, map[string]bool{}
	names := [][]string{{"help"}, {"version"}, {"run"}, {"trust-bundle"}, {"completion", "bash"}, {"completion", "zsh"}}
	for _, command := range cli.Commands() {
		names = append(names, command.Name)
	}
	// The commands that work without a server are not in that list.
	source, err := os.ReadFile("../internal/cli/cli.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, match := range localCommand.FindAllSubmatch(source, -1) {
		names = append(names, strings.Fields(strings.NewReplacer(`"`, " ", ",", " ").Replace(string(match[1]))))
	}
	for _, name := range names {
		complete[strings.Join(name, " ")] = true
		for i := range name {
			groups[strings.Join(name[:i+1], " ")] = true
		}
	}
	return complete, groups
}

// commandWords returns the words of a command line up to its first argument or flag. The
// global options come before them.
func commandWords(line string) (words []string) {
	fields := strings.Fields(line)
	for i := 0; i < len(fields); i++ {
		field := strings.TrimRight(fields[i], ".,:")
		if strings.HasPrefix(field, "-") && len(words) == 0 {
			if field != "--force" && field != "--allow-insecure-http" && !strings.Contains(field, "=") {
				i++ // the option's value
			}
			continue
		}
		if !commandWord.MatchString(field) {
			break
		}
		words = append(words, field)
	}
	return words
}

// serverCommands returns the first words of the commands that the server program has.
func serverCommands(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("../cmd/trstctl/*.go")
	if err != nil {
		t.Fatal(err)
	}
	commands := map[string]bool{}
	for _, file := range files {
		source, err := os.ReadFile(file) // #nosec G304 -- this repository's own source (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range serverSwitch.FindAllSubmatch(source, -1) {
			commands[string(match[1])] = true
		}
	}
	if !commands["doctor"] || !commands["token"] || commands["owners"] {
		t.Fatalf("read the server program's commands as %v", commands)
	}
	return commands
}

// An operator types what the docs, the console and the alerts tell them to. A command that
// was renamed, or never existed, or belongs to the other program, stops them there.
func TestNamedCLICommandsExist(t *testing.T) {
	complete, groups := cliCommands(t)
	if !complete["audit verify"] || !complete["owners list"] {
		t.Fatal("the list of commands is not complete")
	}
	server := serverCommands(t)
	checkServer := func(path, text string) {
		for _, match := range serverArgv.FindAllStringSubmatch(text, -1) {
			if groups[match[1]] && !server[match[1]] {
				t.Errorf("%s hands out the command %s, which belongs to trstctl-cli", path, match[0])
			}
		}
		for _, match := range serverWords.FindAllStringSubmatch(text, -1) {
			if words := match[1] + " " + match[2]; complete[words] && !server[match[1]] {
				t.Errorf("%s names %q, but the server program has no such command: it is trstctl-cli %s", path, "trstctl "+words, words)
			}
		}
	}
	check := func(path, text string, code bool) {
		text = strings.ReplaceAll(text, "\\\n", " ")
		for _, at := range namedCommand.FindAllStringSubmatchIndex(text, -1) {
			words := commandWords(text[at[2]:at[3]])
			if len(words) == 0 {
				continue
			}
			if words[0] == "certs" {
				words[0] = "certificates"
			}
			known := 0
			for known < len(words) && groups[strings.Join(words[:known+1], " ")] {
				known++
			}
			if before := strings.TrimRight(text[strings.LastIndexByte(text[:at[0]], '\n')+1:at[0]], " \t"); known == 0 && (!code || before != "" && !strings.ContainsAny(before[len(before)-1:], "|&;($\x60")) {
				continue // a sentence about the program
			}
			runs := false
			for i := 1; i <= known; i++ {
				runs = runs || complete[strings.Join(words[:i], " ")]
			}
			if !runs && known < len(words) {
				t.Errorf("%s names %q, and there is no such command", path, "trstctl-cli "+strings.Join(words, " "))
			}
		}
	}
	repository := os.DirFS("..")
	for _, tree := range append([]string{"docs", "deploy", "web/src", "internal", "cmd", "README.md"}, paidConsoleSources(t)...) {
		err := fs.WalkDir(repository, tree, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := entry.Name()
			if entry.IsDir() {
				if name == "node_modules" || name == "dist" || name == "__tests__" || name == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if !slices.Contains([]string{".md", ".yml", ".yaml", ".ts", ".tsx", ".go"}, filepath.Ext(name)) || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			raw, err := fs.ReadFile(repository, path)
			if err != nil {
				return err
			}
			check(path, string(raw), false)
			checkServer(path, string(raw))
			if filepath.Ext(name) == ".md" {
				for _, code := range markdownCode.FindAllString(string(raw), -1) {
					check(path, code, true)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
