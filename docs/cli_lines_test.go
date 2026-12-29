// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/cli"
)

var (
	codeBlock   = regexp.MustCompile("(?s)```([a-z]*)\n(.*?)```")
	heredoc     = regexp.MustCompile(`(?s)cat > "?([\w./-]+)"? <<'?([A-Z]+)'?\n(.*?)\n[ \t]*[A-Z]+\n`)
	placeholder = regexp.MustCompile(`<[A-Za-z][\w .:/-]*>`)
)

// shellCommand is one command of a shell example: its words and the file its output goes to.
type shellCommand struct {
	words []string
	out   string
}

// shellCommands splits an example into its commands, those inside $(...) included. It
// knows quotes, comments, pipes, lists and redirections, which is what the docs use.
func shellCommands(text string) (commands []shellCommand) {
	text = placeholder.ReplaceAllString(strings.ReplaceAll(text, "\\\n", " "), "PLACEHOLDER")
	var command shellCommand
	var word strings.Builder
	inWord, redirect := false, false
	endWord := func() {
		switch {
		case !inWord:
		case redirect:
			command.out, redirect = word.String(), false
		default:
			command.words = append(command.words, word.String())
		}
		word.Reset()
		inWord = false
	}
	endCommand := func() {
		endWord()
		if len(command.words) > 0 {
			commands = append(commands, command)
		}
		command, redirect = shellCommand{}, false
	}
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\'':
			quoted, _, _ := strings.Cut(text[i+1:], "'")
			word.WriteString(quoted)
			inWord, i = true, i+len(quoted)+1
		case c == '"':
			end := i + 1
			for depth := 0; end < len(text) && (text[end] != '"' || depth > 0); end++ {
				switch text[end] {
				case '\\':
					end++
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			quoted := text[i+1 : min(end, len(text))]
			if _, inner, ok := strings.Cut(quoted, "$("); ok {
				commands = append(commands, shellCommands(inner)...)
			}
			word.WriteString(strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`).Replace(quoted))
			inWord, i = true, end
		case c == '#' && !inWord:
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case strings.IndexByte("\n;|&()", c) >= 0:
			endCommand()
		case c == '>' || c == '<':
			if word.String() == "2" {
				word.Reset()
				inWord = false
			}
			endWord()
			redirect = true
			for i+1 < len(text) && strings.IndexByte("><& ", text[i+1]) >= 0 {
				i++
			}
		case c == ' ' || c == '\t':
			endWord()
		default:
			if c == '\\' && i+1 < len(text) {
				i++
			}
			word.WriteByte(text[i])
			inWord = true
		}
	}
	endCommand()
	return commands
}

// requestField is a field of an operation's request body, as the API document has it.
type requestField struct {
	Name     string
	Required bool
	Enum     []string
}

// bodyMistakes says what an operation would refuse in a request file from the docs.
func bodyMistakes(body string, fields []requestField) (mistakes []string) {
	var sent map[string]any
	if err := json.Unmarshal([]byte(body), &sent); err != nil {
		if strings.HasPrefix(strings.TrimSpace(body), "{") {
			mistakes = append(mistakes, "the request file is not JSON: "+err.Error())
		}
		return mistakes
	}
	for _, field := range fields {
		value, ok := sent[field.Name]
		if field.Required && !ok {
			mistakes = append(mistakes, "the request file has no "+field.Name)
		}
		if text, _ := value.(string); text != "" && len(field.Enum) > 0 && !strings.HasPrefix(text, "<") && !slices.Contains(field.Enum, text) {
			mistakes = append(mistakes, field.Name+" is "+text+", not one of "+strings.Join(field.Enum, ", "))
		}
	}
	return mistakes
}

// documentedFields returns the request body of every API operation by "METHOD path".
func documentedFields(t *testing.T) map[string][]requestField {
	t.Helper()
	raw, err := os.ReadFile("../internal/cli/request_bodies.gen.json")
	if err != nil {
		t.Fatal(err)
	}
	var bodies map[string]struct{ Fields []requestField }
	if err := json.Unmarshal(raw, &bodies); err != nil {
		t.Fatal(err)
	}
	fields := map[string][]requestField{}
	for operation, body := range bodies {
		fields[operation] = body.Fields
	}
	return fields
}

// shellPages calls visit for every shell example in the docs, page by page, with what
// the page has put into files so far.
func shellPages(t *testing.T, visit func(page string, files map[string]string, commands []shellCommand)) {
	t.Helper()
	repository := os.DirFS("..")
	for _, tree := range []string{"docs", "deploy", "README.md"} {
		err := fs.WalkDir(repository, tree, func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || path.Ext(name) != ".md" {
				return err
			}
			raw, err := fs.ReadFile(repository, name)
			if err != nil {
				return err
			}
			files := map[string]string{}
			for _, block := range codeBlock.FindAllStringSubmatch(string(raw), -1) {
				if !slices.Contains([]string{"", "bash", "sh", "shell", "console"}, block[1]) {
					continue
				}
				for _, file := range heredoc.FindAllStringSubmatch(block[2], -1) {
					files[path.Clean(file[1])] = file[3]
				}
				visit(name, files, shellCommands(heredoc.ReplaceAllString(block[2], "\n")))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The CLI's own parser reads every command line in the docs, with the request file that
// the page shows for it. An option, argument or --force that is missing or wrong stops an
// operator at the first line they copy; so does a request file that the server refuses.
func TestDocumentedCLILinesAreAccepted(t *testing.T) {
	bodies := documentedFields(t)
	remote := map[string][]requestField{}
	for _, command := range cli.Commands() {
		remote[strings.Join(command.Name, " ")] = bodies[command.Method+" "+command.Path]
	}
	source, err := os.ReadFile("../internal/cli/cli.go")
	if err != nil {
		t.Fatal(err)
	}
	local := []string{}
	for _, match := range localCommand.FindAllSubmatch(source, -1) {
		local = append(local, strings.Join(strings.Fields(strings.NewReplacer(`"`, " ", ",", " ").Replace(string(match[1]))), " "))
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer server.Close()

	checked := 0
	shellPages(t, func(page string, files map[string]string, commands []shellCommand) {
		piped := ""
		for _, command := range commands {
			words := command.words
			for len(words) > 0 && (strings.Contains(words[0], "=") && words[0][0] != '-' || slices.Contains([]string{"$", "if", "while", "until", "!", "then", "do", "exec"}, words[0])) {
				words = words[1:]
			}
			if len(words) == 0 {
				continue
			}
			if words[0] == "printf" || words[0] == "echo" {
				piped = strings.TrimSuffix(words[len(words)-1], `\n`)
				if command.out != "" {
					files[path.Clean(command.out)], piped = piped, ""
				}
				continue
			}
			if path.Base(words[0]) != "trstctl-cli" || len(words) < 2 {
				piped = ""
				continue
			}
			args := slices.Clone(words[1:])
			name := strings.Join(commandWords(strings.Join(args, " ")), " ")
			name = strings.Replace(name, "certs", "certificates", 1)
			is := func(command string) bool { return name == command || strings.HasPrefix(name, command+" ") }
			operation := ""
			for command := range remote {
				if is(command) && len(command) > len(operation) {
					operation = command
				}
			}
			if operation == "" || slices.ContainsFunc(local, is) {
				continue // it only names a group, or works without a server
			}
			body, shown := `{}`, false
			for i := 1; i < len(args); i++ {
				switch args[i-1] {
				case "-f", "--file", "--csr":
					if content, ok := files[path.Clean(args[i])]; ok {
						body, shown = content, true
					} else if args[i] == "-" && piped != "" {
						body, shown = piped, true
					}
					args[i] = "-"
				case "--server", "--ca-file", "--token-file":
					args[i-1] = "--tenant" // this test has its own server
				}
			}
			piped = ""
			var stdout, stderr bytes.Buffer
			code := cli.Run(t.Context(), args, cli.Env{Server: server.URL, HTTPClient: server.Client(), Token: "t"}, strings.NewReader(body), &stdout, &stderr)
			checked++
			complaint := strings.TrimSpace(stderr.String())
			if !shown && (strings.Contains(complaint, "request body requires") || strings.Contains(complaint, "--csr needs one signed")) {
				continue // the page describes the file instead of showing it
			}
			mistakes := []string{}
			if code == 2 || shown && strings.Contains(complaint, "documents no field") {
				mistakes = append(mistakes, complaint)
			}
			if shown {
				mistakes = append(mistakes, bodyMistakes(body, remote[operation])...)
			}
			for _, mistake := range mistakes {
				t.Errorf("%s: %s\n\t%s", page, strings.Join(words, " "), mistake)
			}
		}
	})
	if checked < 650 {
		t.Fatalf("checked %d command lines; the docs have more", checked)
	}
}

// The documented curl calls name a route that the API serves, with a method it takes and
// a body it accepts.
func TestDocumentedCurlCallsMatchTheAPI(t *testing.T) {
	raw, err := os.ReadFile("../internal/api/testdata/openapi.golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths map[string]map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	type route struct {
		pattern *regexp.Regexp
		path    string
	}
	routes := []route{}
	for served := range document.Paths {
		pattern := regexp.MustCompile(`\\\{[^}]*\\\}`).ReplaceAllString(regexp.QuoteMeta(served), `[^/]+`)
		if strings.HasSuffix(served, "/{name}") {
			pattern += `(/[^/]+)*` // a secret's name may have slashes
		}
		routes = append(routes, route{regexp.MustCompile("^" + pattern + "$"), served})
	}
	fields := documentedFields(t)
	variable := regexp.MustCompile(`\$\{?\w+\}?`)
	checked := 0
	shellPages(t, func(page string, files map[string]string, commands []shellCommand) {
		for _, command := range commands {
			if command.words[0] != "curl" {
				continue
			}
			method, url, body := "", "", ""
			for i, word := range command.words[1:] {
				switch previous := command.words[i]; {
				case previous == "-X" || previous == "--request":
					method = word
				case previous == "-d" || strings.HasPrefix(previous, "--data") || previous == "--json":
					body = word
					if file, ok := strings.CutPrefix(word, "@"); ok {
						body = files[path.Clean(file)]
					}
					if method == "" {
						method = "POST"
					}
				case strings.Contains(word, "/api/v1/"):
					url = word[strings.Index(word, "/api/v1/"):]
				}
			}
			url, _, _ = strings.Cut(url, "?")
			// The licensed families and the document itself are not in the document.
			if url == "" || url == "/api/v1/openapi.json" || strings.HasPrefix(url, "/api/v1/pcas/") || strings.HasPrefix(url, "/api/v1/pqc/migrations") {
				continue
			}
			if method == "" {
				method = "GET"
			}
			checked++
			url = variable.ReplaceAllString(url, "x")
			served := ""
			for _, candidate := range routes {
				if _, ok := document.Paths[candidate.path][strings.ToLower(method)]; ok && candidate.pattern.MatchString(url) {
					served = candidate.path
				}
			}
			if served == "" {
				t.Errorf("%s: the API does not serve %s %s", page, method, url)
				continue
			}
			if body == "" {
				continue
			}
			for _, mistake := range bodyMistakes(body, fields[method+" "+served]) {
				t.Errorf("%s: %s %s\n\t%s", page, method, url, mistake)
			}
		}
	})
	if checked < 40 {
		t.Fatalf("checked %d curl calls; the docs have more", checked)
	}
}
