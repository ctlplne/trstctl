// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

const completionUsage = "Usage: trstctl-cli completion <bash|zsh>"

// Emit a static command tree. Pressing Tab never reads a token, a file or a
// server, and no words entered by the operator are passed to another process.
func writeCompletion(args []string, globals *flag.FlagSet, out, stderr io.Writer) int {
	if len(args) > 0 && commandHelpRequested(args[len(args)-1:]) {
		_, _ = fmt.Fprintln(out, completionUsage)
		return 0
	}
	if len(args) != 1 || (args[0] != "bash" && args[0] != "zsh") {
		_, _ = fmt.Fprintln(stderr, completionUsage)
		return 2
	}
	tree := map[string][]string{}
	for _, cmd := range helpCommands() {
		for i, name := range cmd.Name {
			key := strings.Join(cmd.Name[:i], " ")
			tree[key] = append(tree[key], name)
		}
		key := strings.Join(cmd.Name, " ")
		for _, q := range cmd.Query {
			tree[key] = append(tree[key], "--"+strings.ReplaceAll(q, "_", "-"))
		}
		switch cmd.Body {
		case bodyTransition:
			tree[key] = append(tree[key], "-f", "--csr")
		case bodyFile, bodyApprovalFile, bodyCertificateFile, bodyChangeSetFile, bodyChangeSetApply, bodyOptionalFile:
			tree[key] = append(tree[key], "-f")
		case bodyEnabledFlag, bodyScheduleFlag:
			tree[key] = append(tree[key], "--enabled")
		case bodyReasonOrFile:
			tree[key] = append(tree[key], "--reason", "-f")
		case bodyReasonFlag:
			tree[key] = append(tree[key], "--reason")
		case bodyRoleAnswer:
			tree[key] = append(tree[key], "--answer", "--reason", "--role")
		case bodyNewSigningKey:
			tree[key] = append(tree[key], "--name", "--algorithm")
		case bodyKeyExchange:
			tree[key] = append(tree[key], "--new-key", "--reason")
		case bodyUncertainRelease:
			tree[key] = append(tree[key], "--reason", "--acknowledge", "--approval-request-id")
		}
		if cmd.Destructive() {
			tree[key] = append(tree[key], "--force")
		}
	}
	tree[""] = append(tree[""], "certs", "help", "--help")
	tree["help"] = append(tree["help"], "--all", "--markdown")
	tree["certificates list"] = append(tree["certificates list"], "--expiring-in", "--output")
	var values []string
	globals.VisitAll(func(f *flag.Flag) {
		tree[""] = append(tree[""], "--"+f.Name)
		b, ok := f.Value.(interface{ IsBoolFlag() bool })
		if !ok || !b.IsBoolFlag() {
			values = append(values, "-"+f.Name, "--"+f.Name)
		}
	})
	_, _ = fmt.Fprint(out, `_trstctl_cli_choices() {
  local route="" word skip=0
  for word in "$@"; do
    if [ "$skip" = 1 ]; then skip=0; continue; fi
    if [ -z "$route" ]; then
      case "$word" in
`)
	_, _ = fmt.Fprintf(out, "        %s) skip=1; continue ;;\n", strings.Join(values, "|"))
	_, _ = fmt.Fprint(out, `        -*=*) continue ;;
        -*) continue ;;
        certs) word=certificates ;;
      esac
    fi
    route="${route:+$route }$word"
  done
  [ "$skip" = 0 ] || return 0
  case "$route" in
`)
	keys := slices.Sorted(maps.Keys(tree))
	// A flag can follow a positional resource ID. Prefer a deeper subcommand
	// before the enclosing command when matching that completed route.
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, key := range keys {
		words := tree[key]
		slices.Sort(words)
		words = slices.Compact(words)
		quoted := make([]string, len(words))
		for i, word := range words {
			quoted[i] = shellLiteral(word)
		}
		_, _ = fmt.Fprintf(out, "    %s) printf '%%s\\n' %s ;;\n", shellLiteral(key), strings.Join(quoted, " "))
		if key != "" {
			var flags []string
			for _, word := range words {
				if strings.HasPrefix(word, "-") {
					flags = append(flags, shellLiteral(word))
				}
			}
			if len(flags) > 0 {
				_, _ = fmt.Fprintf(out, "    %s*) printf '%%s\\n' %s ;;\n", shellLiteral(key+" "), strings.Join(flags, " "))
			}
		}

	}
	_, _ = fmt.Fprintln(out, "  esac\n}")
	if args[0] == "bash" {
		_, _ = fmt.Fprint(out, `_trstctl_cli_complete() {
  local word prefix="${COMP_WORDS[COMP_CWORD]}"
  COMPREPLY=()
  while IFS= read -r word; do
    [[ $word == "$prefix"* ]] && COMPREPLY+=("$word")
  done < <(_trstctl_cli_choices "${COMP_WORDS[@]:1:COMP_CWORD-1}")
  return 0
}
complete -F _trstctl_cli_complete trstctl-cli
`)
	} else {
		_, _ = fmt.Fprint(out, `_trstctl_cli_complete() {
  local -a choices
  choices=("${(@f)$(_trstctl_cli_choices "${words[@]:1:$((CURRENT-2))}")}")
  (( ${#choices} )) && compadd -- "${choices[@]}"
}
compdef _trstctl_cli_complete trstctl-cli
`)
	}
	return 0
}

func shellLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

func writeCommandReference(w io.Writer) {
	_, _ = fmt.Fprintln(w, "# trstctl-cli command reference")
	commands := helpCommands()
	slices.SortFunc(commands, func(a, b Command) int { return strings.Compare(strings.Join(a.Name, " "), strings.Join(b.Name, " ")) })
	for _, cmd := range commands {
		_, _ = fmt.Fprintf(w, "\n## trstctl-cli %s\n\n", strings.Join(cmd.Name, " "))
		if cmd.Method == "" {
			_, _ = fmt.Fprintln(w, cmd.Summary)
			continue
		}
		_, _ = fmt.Fprintln(w, "~~~text")
		commandUsage(w, cmd)
		_, _ = fmt.Fprintln(w, "~~~")
	}
}
