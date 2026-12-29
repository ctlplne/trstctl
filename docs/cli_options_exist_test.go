// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"context"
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
	clientProgram = regexp.MustCompile(`\btrstctl-cli[ \t]`)
	longOption    = regexp.MustCompile(`(?:^|[\s\[(|"'\x60=])--([a-z][a-z0-9-]*)`)
	goStyleOption = regexp.MustCompile(`(?m)^  -([a-z][a-z0-9-]*)`)
	scriptText    = regexp.MustCompile("\"(?:[^\"\\\\\n]|\\\\.)*trstctl-cli(?:[^\"\\\\\n]|\\\\.)*\"|'(?:[^'\\\\\n]|\\\\.)*trstctl-cli(?:[^'\\\\\n]|\\\\.)*'|`(?:[^`\\\\\n]|\\\\.)*trstctl-cli(?:[^`\\\\\n]|\\\\.)*`")
	generalOption = regexp.MustCompile(`:= fs\.[A-Za-z]+\("([a-z-]+)"`)
)

// shellWords splits one command line up to its end: a line break, a pipe, a semicolon, an
// ampersand, a closing bracket, a comment or a backtick that is not quoted. quoted holds
// the words that came in quotes, which are never options.
func shellWords(text string) []string {
	var words []string
	var word strings.Builder
	started, quoted := false, false
	flush := func() {
		if started && !quoted {
			words = append(words, word.String())
		}
		word.Reset()
		started, quoted = false, false
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == ' ' || c == '\t':
			flush()
		case strings.IndexByte("\n|;&)`", c) >= 0, c == '#' && !started:
			flush()
			return words
		case c == '"' || c == '\'':
			end := strings.IndexByte(text[i+1:], c)
			if end < 0 {
				flush()
				return words
			}
			if !started {
				quoted = true
			}
			started = true
			i += end + 1
		default:
			started = true
			word.WriteByte(c)
		}
	}
	flush()
	return words
}

// A command that is right and an option that it does not have stop the reader in the same
// way. Each option that a document or the console gives to trstctl-cli is one that the
// command's own help names.
func TestNamedCLICommandsHaveTheirOptions(t *testing.T) {
	complete, _ := cliCommands(t)
	source, err := os.ReadFile("../internal/cli/cli.go")
	if err != nil {
		t.Fatal(err)
	}
	// These options come before the command. After it the program refuses all but two of them.
	general := map[string]bool{"help": true, "version": true}
	for _, match := range generalOption.FindAllSubmatch(source, -1) {
		general[string(match[1])] = true
	}
	if !general["server"] || !general["token-file"] {
		t.Fatalf("read the general options as %v", general)
	}
	known := map[string]map[string]bool{"help": {"all": true, "markdown": true}}
	optionsOf := func(name string) map[string]bool {
		if options, ok := known[name]; ok {
			return options
		}
		var out strings.Builder
		cli.Run(context.Background(), append(strings.Fields(name), "--help"), cli.Env{ConfigDir: t.TempDir()}, strings.NewReader(""), &out, &out)
		options := map[string]bool{}
		for _, match := range longOption.FindAllStringSubmatch(out.String(), -1) {
			options[match[1]] = true
		}
		for _, match := range goStyleOption.FindAllStringSubmatch(out.String(), -1) {
			options[match[1]] = true
		}
		known[name] = options
		return options
	}
	checked := 0
	check := func(path, text string) {
		text = strings.ReplaceAll(text, "\\\n", " ") // a command over several lines
		for _, at := range clientProgram.FindAllStringIndex(text, -1) {
			words := shellWords(text[at[1]:])
			name, rest := "", 0
			for i := 0; i < len(words); i++ {
				if strings.HasPrefix(words[i], "-") && name == "" {
					option, _, valued := strings.Cut(strings.TrimLeft(words[i], "-"), "=")
					if checked++; !general[option] && commandWord.MatchString(option) {
						t.Errorf("%s gives --%s to trstctl-cli before its command, and there is no such option", path, option)
					}
					if !valued && !slices.Contains([]string{"force", "allow-insecure-http", "no-key-memory", "version", "help"}, option) {
						i++ // the option's value
					}
					continue
				}
				candidate := strings.TrimSpace(name + " " + words[i])
				if !commandWord.MatchString(words[i]) {
					break
				}
				name = candidate
				if complete[candidate] {
					rest = i + 1
				}
			}
			for name != "" && !complete[name] {
				name = name[:max(strings.LastIndexByte(name, ' '), 0)]
			}
			if name == "" {
				continue
			}
			for _, word := range words[rest:] {
				if word == "--" {
					break // what follows belongs to the program that the command starts
				}
				option, ok := strings.CutPrefix(word, "--")
				if !ok {
					continue
				}
				option, _, _ = strings.Cut(strings.TrimRight(option, ".,:]"), "=")
				if !commandWord.MatchString(option) {
					continue
				}
				checked++
				switch {
				case option == "force", option == "file", option == "help", optionsOf(name)[option]:
				case general[option]:
					t.Errorf("%s gives --%s after trstctl-cli %s; it goes before the command", path, option, name)
				default:
					t.Errorf("%s gives --%s to trstctl-cli %s, which has no such option", path, option, name)
				}
			}
		}
	}
	repository := os.DirFS("..")
	for _, tree := range append([]string{"docs", "deploy", "web/src", "README.md"}, paidConsoleSources(t)...) {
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
			if !slices.Contains([]string{".md", ".yml", ".yaml", ".ts", ".tsx"}, filepath.Ext(name)) {
				return nil
			}
			raw, err := fs.ReadFile(repository, path)
			if err != nil {
				return err
			}
			switch filepath.Ext(name) {
			case ".md":
				for _, code := range markdownCode.FindAllString(string(raw), -1) {
					check(path, strings.Trim(code, "`"))
				}
			case ".ts", ".tsx":
				for _, line := range strings.Split(string(raw), "\n") {
					literals := scriptText.FindAllString(line, -1)
					if literals == nil {
						check(path, line) // one line of a longer template
					}
					for _, literal := range literals {
						check(path, strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\'`, `'`, `\"`, `"`, "\\`", "`").Replace(literal[1:len(literal)-1]))
					}
				}
			default:
				check(path, string(raw))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 200 {
		t.Fatalf("checked only %d options", checked)
	}
}
