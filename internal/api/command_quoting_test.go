// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// commandStart is the beginning of a command that a person copies into a shell.
var commandStart = regexp.MustCompile(`\b(cat |sudo ([a-z/]|$)|sudoedit |certutil -|trstctl-cli ([a-z]|$)|trstctl-agent -|trstctl (admin|token|--)|kubectl [-a-z]|openssl [a-z0-9]|systemctl [a-z]|curl -|chmod [0-7+-]|chown (-R |root )|tee -|keytool -|icacls |msiexec /|docker (compose|exec|run) )`)

// commandEnd is where a command inside a longer sentence is over.
var commandEnd = regexp.MustCompile("\\. [A-Z]|\\)\\. |\\.$|` |' |\n")

// quoting is what makes a value one word of the command around it.
var quoting = regexp.MustCompile(`\b(ShellWord|shellArg|shellQuote|shellQuoteArgument|formatCommandArgv)\(`)

// valuesThatNeedNoQuoting names each other value that stands in or after a
// command, and why it cannot change what the command does.
var valuesThatNeedNoQuoting = map[string]string{
	"internal/agent/upgradeguard/files_windows.go: path":                                                                      "a Windows command: the path stands in double quotes, which a Windows path cannot hold",
	"internal/api/certificates.go: requestedOwner":                                                                            "stands in the text of the JSON file that the command reads, not in the command",
	"internal/api/certificates.go: prior.ID":                                                                                  "stands in the text of the JSON file that the command reads, not in the command",
	"internal/api/incident_ca_anchors.go: newRootFile":                                                                        "a constant file name",
	`internal/connector/native/fileaccess/owner_unix.go: strings.Join(paths[group], " ")`:                                     "each path was quoted with ShellWord when it was collected",
	"web/src/pages/wizard/SetupKeyBackup.tsx: kit":                                                                            "a constant file name",
	"web/src/pages/wizard/SetupKeyBackup.tsx: podKit":                                                                         "a constant file name",
	"web/src/pages/ApiExplorer.tsx: methodLabel(entry.method)":                                                                "a method of the API catalog that the console is built with",
	"web/src/pages/ApiExplorer.tsx: entry.examplePath":                                                                        "a path of the API catalog that the console is built with",
	"web/src/pages/audit/AuditEvidenceBundle.tsx: filename":                                                                   "a constant file name",
	`web/src/pages/audit/AuditEvidenceBundle.tsx: hasTimestamp ? " --tsa-root tsa-root.pem --require-anchor" : ""`:            "one of two constants",
	"web/src/lib/foundCertificate.ts: file":                                                                                   "certificateDNSNames passes DNS labels only",
	"web/src/lib/foundCertificate.ts: names[0]":                                                                               "certificateDNSNames passes DNS labels only",
	"web/src/lib/foundCertificate.ts: sans":                                                                                   "DNS labels and addresses that both filters passed",
	"web/src/pages/RequestCredential.tsx: source.openssl.req.new.newkey.ec.pkeyopt.ec.param.c1a1d7efe2 value1=csrExampleName": "safeCSRExampleName passes DNS labels only",
	"web/src/pages/posture/CBOMImportPanel.tsx: posture.cbom.import.reviewMore offset=review.next_offset":                     "a number",
}

// Every command that a page or an answer offers is often run as root, so a value
// in it is quoted where the command is built.
func TestEveryCommandWithAValueQuotesIt(t *testing.T) {
	const root = "../.."
	found := map[string]bool{}
	check := func(file, value string) {
		key := file + ": " + value
		found[key] = true
		if !quoting.MatchString(value) && valuesThatNeedNoQuoting[key] == "" {
			t.Errorf("%s stands in a command without quotes: quote it with ShellWord (console: shellArg), or say in valuesThatNeedNoQuoting why it cannot change the command", key)
		}
	}
	each := func(dirs []string, suffixes []string, visit func(rel, path string)) {
		for _, dir := range dirs {
			err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				name := d.Name()
				if d.IsDir() || strings.Contains(name, "_test.") || strings.Contains(name, ".test.") || strings.Contains(name, ".gen.") {
					return nil
				}
				for _, suffix := range suffixes {
					if strings.HasSuffix(name, suffix) {
						rel, err := filepath.Rel(root, path)
						if err != nil {
							return err
						}
						visit(filepath.ToSlash(rel), path)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	goDirs := repotree.Trees(t, root+"/internal/api", root+"/internal/connector", root+"/internal/agent", root+"/ee")
	webDirs := repotree.Trees(t, root+"/web/src", root+"/ee/web/src")
	each(goDirs, []string{".go"}, func(rel, path string) {
		for _, value := range goCommandValues(t, path) {
			check(rel, value)
		}
	})
	sources, messages := map[string]string{}, map[string]string{}
	each(webDirs, []string{".ts", ".tsx"}, func(rel, path string) {
		body, err := os.ReadFile(path) // #nosec G304 -- a source file of this tree (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(rel, "i18n/messages.ts") {
			messages[rel] = string(body)
			return
		}
		sources[rel] = string(body)
	})
	for rel, text := range sources {
		// A command written as "..." + `...` is one text.
		text = joinedToTemplate.ReplaceAllString(text, "`$1")
		for _, literal := range templateLiteral.FindAllString(text, -1) {
			for _, value := range valuesAfterCommand(literal, templateValue) {
				check(rel, value)
			}
		}
	}
	for _, text := range messages {
		for _, message := range messageText.FindAllStringSubmatch(text, -1) {
			for _, name := range valuesAfterCommand(message[2], messageValue) {
				// The value is what each caller of the message passes.
				call := regexp.MustCompile(`"` + regexp.QuoteMeta(message[1]) + `",\s*\{[^}]*?\b` + name + `\b:?\s*([^,}]*)`)
				for rel, source := range sources {
					for _, passed := range call.FindAllStringSubmatch(source, -1) {
						check(rel, message[1]+" "+name+"="+strings.TrimSpace(passed[1]))
					}
				}
			}
		}
	}
	for key := range valuesThatNeedNoQuoting {
		if !found[key] && !strings.HasPrefix(key, "ee/") {
			t.Errorf("valuesThatNeedNoQuoting names %q, which no command holds any more", key)
		}
	}
}

var (
	templateLiteral  = regexp.MustCompile("`[^`]*`")
	joinedToTemplate = regexp.MustCompile(`"((?:[^"\\\n]|\\.)*)"\s*\+\s*` + "`")
	templateValue    = regexp.MustCompile(`\$\{((?:[^{}]|\{[^{}]*\})*)\}`)
	messageText      = regexp.MustCompile(`"([a-zA-Z0-9._-]+)": \{\s*defaultMessage:\s*((?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'))`)
	messageValue     = regexp.MustCompile(`\{([a-zA-Z0-9]+)\}`)
)

// valuesAfterCommand returns the values of text from its first command on.
func valuesAfterCommand(text string, value *regexp.Regexp) []string {
	at := commandStart.FindStringIndex(text)
	if at == nil {
		return nil
	}
	command := text[at[0]:]
	if end := commandEnd.FindStringIndex(command); end != nil {
		command = command[:end[0]]
	}
	var out []string
	for _, match := range value.FindAllStringSubmatch(command, -1) {
		out = append(out, match[1])
	}
	return out
}

// goCommandValues returns, from each string that path builds around a command,
// every part that stands after the command and is not written in the source.
func goCommandValues(t *testing.T, path string) []string {
	t.Helper()
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	source := func(e ast.Expr) string {
		var b strings.Builder
		if err := printer.Fprint(&b, set, e); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	literal := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		text, err := strconv.Unquote(lit.Value)
		return text, err == nil
	}
	var parts func(e ast.Expr) []ast.Expr
	parts = func(e ast.Expr) []ast.Expr {
		if join, ok := e.(*ast.BinaryExpr); ok && join.Op == token.ADD {
			return append(parts(join.X), parts(join.Y)...)
		}
		return []ast.Expr{e}
	}
	// opens says whether text leaves a command open for the next part.
	opens := func(open bool, text string) bool {
		if at := commandStart.FindStringIndex(text); at != nil {
			return !commandEnd.MatchString(text[at[0]:])
		}
		return open && !commandEnd.MatchString(text)
	}
	var out []string
	growing := map[string]bool{} // variables that hold the start of a command
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.AssignStmt:
			name, ok := node.Lhs[0].(*ast.Ident)
			if !ok || len(node.Rhs) != 1 {
				return true
			}
			if node.Tok == token.ADD_ASSIGN && growing[name.Name] {
				if _, fixed := literal(node.Rhs[0]); !fixed {
					out = append(out, source(node.Rhs[0]))
				}
			} else if text, ok := literal(node.Rhs[0]); ok {
				growing[name.Name] = opens(false, text)
			}
		case *ast.BinaryExpr:
			if node.Op != token.ADD {
				return true
			}
			command := false
			for _, part := range parts(node) {
				if text, ok := literal(part); ok {
					command = opens(command, text)
				} else if command {
					out = append(out, source(part))
				}
			}
			return false
		case *ast.CallExpr:
			for i, argument := range node.Args {
				var format strings.Builder
				for _, part := range parts(argument) {
					if text, ok := literal(part); ok {
						format.WriteString(text)
					}
				}
				at := commandStart.FindStringIndex(format.String())
				if at == nil {
					continue
				}
				command := format.String()[at[0]:]
				if end := commandEnd.FindStringIndex(command); end != nil {
					command = command[:end[0]]
				}
				if !strings.Contains(command, "%") {
					continue
				}
				// The verbs before the command take the first arguments.
				first := min(len(node.Args), i+1+strings.Count(format.String()[:at[0]], "%"))
				for _, value := range node.Args[first:min(len(node.Args), first+strings.Count(command, "%"))] {
					out = append(out, source(value))
				}
				return false
			}
		}
		return true
	})
	return out
}
