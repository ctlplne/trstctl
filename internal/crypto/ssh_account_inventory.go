// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

// A260: privileged account discovery reads a host's accounts over SSH with
// the local-account rotator's administrator (A240), its host key pinned. The
// only command is sshAccountInventoryScript, fixed here: it reads the account
// and group databases, the sudoers files and each account's authorized keys
// files, and changes nothing. Authorized keys leave this package as their
// type and SHA-256 fingerprint only.
//
// A260-L2: the authorized keys files are the ones sshd reads. The script
// takes AuthorizedKeysFile from the host's sshd_config, with its Include
// files read in place, outside any Match block; the first one set wins, as in
// sshd. With none set, they are sshd's defaults (.ssh/authorized_keys and
// .ssh/authorized_keys2); set to none, no file is read. Each pattern is expanded per account (%u, %h, %U,
// %%, a leading ~; a relative path is under the home directory) by awk, from
// the account's fields in its environment, so a passwd field is never code.
// An AuthorizedKeysCommand is named too: the keys it returns cannot be read
// from a file.
//
// A260-L3: a sudoers file a non-root administrator cannot read hides who may
// run what. When one is unreadable and sudo lets the administrator list other
// users' rights (sudoers' list pseudo-command, run as any user: `admin ALL =
// (ALL) NOPASSWD: list`), the script asks sudo itself, `sudo -n -l -U
// <account>`, for every account with a login shell. A listing sudo refuses
// (it exits non-zero) is marked unlisted: that account's rights stay unknown,
// never read as none. Every sudo call reads /dev/null: the script arrives on
// stdin, and nothing it runs may read the rest of it.

// sshAccountInventoryScript prints framed sections; a file it cannot read is
// named as unreadable rather than skipped. C0401: the content of sudoers and
// authorized keys files is written by host users, so every content line is
// bounded (head -c, cut -b) and prefixed "| "; the parser reads a line
// without the prefix as framing and a prefixed one only as content.
const sshAccountInventoryScript = `LC_ALL=C; export LC_ALL
echo '=== passwd'; getent passwd
echo '=== group'; getent group
echo '=== sudoers'
for f in /etc/sudoers /etc/sudoers.d/*; do
  [ -f "$f" ] || continue
  if [ -r "$f" ]; then echo "--- $f"; head -c 262144 "$f" | cut -b1-16384 | sed 's/^/| /'; echo; else echo "--- $f unreadable"; fi
done
sshd_config_lines() {
  [ -r /etc/ssh/sshd_config ] || return 0
  while IFS= read -r line; do
    case "$line" in
      [Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]=]*)
        set -f
        for pattern in ${line#*[[:space:]=]}; do
          set +f
          case "$pattern" in /*) ;; *) pattern="/etc/ssh/$pattern" ;; esac
          for f in $pattern; do
            [ -r "$f" ] && cat "$f"
            echo '#trstctl-include-end'
          done
          set -f
        done
        set +f ;;
      *) printf '%s\n' "$line" ;;
    esac
  done < /etc/ssh/sshd_config
}
keys_config=$(sshd_config_lines | awk '
  $0 == "#trstctl-include-end" { inmatch = 0; next }
  { sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
  $0 == "" || substr($0, 1, 1) == "#" { next }
  {
    if (match($0, /^[A-Za-z]+[ \t]*=[ \t]*/)) { key = substr($0, 1, RLENGTH); sub(/[ \t]*=[ \t]*$/, "", key); value = substr($0, RLENGTH + 1) }
    else { key = $1; value = substr($0, length($1) + 1); sub(/^[ \t]+/, "", value) }
    key = tolower(key)
  }
  key == "match" { inmatch = 1; next }
  inmatch { next }
  key == "authorizedkeysfile" && files == "" { files = value }
  key == "authorizedkeyscommand" && command == "" { command = value }
  END {
    gsub(/"/, "", files)
    if (tolower(files) == "none") files = "none"
    else if (files == "") files = ".ssh/authorized_keys .ssh/authorized_keys2"
    print "files " files
    if (command != "" && tolower(command) != "none") print "command"
  }')
echo '=== sshd'
printf '%s\n' "$keys_config"
keys_files=$(printf '%s\n' "$keys_config" | sed -n 's/^files //p')
echo '=== keys'
[ "$keys_files" = none ] || getent passwd | while IFS=: read -r name _ uid _ _ home _; do
  printf '%s\n' "$keys_files" | name="$name" home="$home" uid="$uid" awk '
    function expand(p,    out, i, c, n) {
      if (p == "~") p = "%h"
      else if (substr(p, 1, 2) == "~/") p = "%h/" substr(p, 3)
      out = ""
      for (i = 1; i <= length(p); i++) {
        c = substr(p, i, 1)
        if (c == "%" && i < length(p)) {
          n = substr(p, i + 1, 1)
          if (n == "%") { out = out "%"; i++; continue }
          if (n == "u") { out = out ENVIRON["name"]; i++; continue }
          if (n == "h") { out = out ENVIRON["home"]; i++; continue }
          if (n == "U") { out = out ENVIRON["uid"]; i++; continue }
        }
        out = out c
      }
      if (substr(out, 1, 1) != "/") out = ENVIRON["home"] "/" out
      return out
    }
    { for (i = 1; i <= NF; i++) { f = expand($i); if (!(f in seen)) { seen[f] = 1; print f } } }' |
  while IFS= read -r f; do
    [ -e "$f" ] || continue
    if [ -r "$f" ]; then echo "--- $name"; head -c 65536 "$f" | cut -b1-16384 | sed 's/^/| /'; echo; else echo "--- $name unreadable"; fi
  done
done
echo '=== sudo-list'
sudoers_hidden=''
for f in /etc/sudoers /etc/sudoers.d/*; do
  [ -f "$f" ] || continue
  [ -r "$f" ] || sudoers_hidden=1
done
if [ -n "$sudoers_hidden" ] && command -v sudo >/dev/null 2>&1 && sudo -n -l -U root </dev/null >/dev/null 2>&1; then
  getent passwd | while IFS=: read -r name _ _ _ _ _ shell; do
    case "$shell" in */nologin|*/false) continue ;; esac
    if listing=$(sudo -n -l -U "$name" </dev/null 2>/dev/null); then
      echo "--- $name"
      printf '%s\n' "$listing" | head -n 200
    else
      echo "--- $name unlisted"
    fi
  done
fi
echo '=== end'
`

// sshAccountInventoryLimit bounds what a host may return.
const sshAccountInventoryLimit = 4 << 20

// SSHSudoersFile is one sudoers file the inventory read, or could not.
type SSHSudoersFile struct {
	Path     string
	Readable bool
	Lines    []string
}

// SSHAuthorizedKey is one authorized key, reduced to what identifies it.
type SSHAuthorizedKey struct {
	Type        string
	Fingerprint string
	// Restricted is set when the key carries options (command=, from=, ...).
	Restricted bool
}

// SSHAccountKeys is an account's authorized keys, or that they could not be
// read.
type SSHAccountKeys struct {
	Account  string
	Readable bool
	Keys     []SSHAuthorizedKey
}

// SSHAccountInventory is what a host's read-only inventory returned.
type SSHAccountInventory struct {
	Passwd  []string
	Group   []string
	Sudoers []SSHSudoersFile
	Keys    []SSHAccountKeys
	// KeyFiles are the AuthorizedKeysFile patterns the keys were read from
	// (A260-L2): the host's sshd_config, or sshd's defaults.
	KeyFiles []string
	// KeysCommand reports an AuthorizedKeysCommand: keys it returns are
	// not in any file the inventory read.
	KeysCommand bool
	// SudoList is sudo's own listing of each login account's rights, read
	// when a sudoers file was unreadable and the administrator may list
	// other users' rights (A260-L3); nil when it was not read. An account
	// whose listing sudo refused is absent.
	SudoList map[string][]string
}

// ReadSSHAccountInventory runs the fixed read-only inventory on target as
// its administrator.
func ReadSSHAccountInventory(ctx context.Context, target SSHAccountTarget, adminPKCS8 []byte) (SSHAccountInventory, error) {
	if target.Windows {
		return SSHAccountInventory{}, errors.New("account inventory reads Linux and Unix hosts")
	}
	key, err := LockedKeyFromPKCS8PEM(adminPKCS8)
	if err != nil {
		return SSHAccountInventory{}, errors.New("account inventory requires a supported PKCS#8 administrator key")
	}
	defer key.Destroy()
	signer, err := sshSignerFromDigestSigner(key)
	if err != nil {
		return SSHAccountInventory{}, errors.New("account inventory administrator key cannot authenticate")
	}
	client, closeClient, err := dialPinnedSSH(ctx, target, target.AdminUser, ssh.PublicKeys(signer))
	if err != nil {
		return SSHAccountInventory{}, err
	}
	defer closeClient()
	session, err := client.NewSession()
	if err != nil {
		return SSHAccountInventory{}, err
	}
	defer func() { _ = session.Close() }()
	var out bytes.Buffer
	session.Stdout = &limitedBuffer{buf: &out, limit: sshAccountInventoryLimit}
	session.Stdin = strings.NewReader(sshAccountInventoryScript)
	// A non-root administrator reads what it can; root-only files are
	// reported unreadable.
	if err := session.Run("sh -s"); err != nil {
		return SSHAccountInventory{}, errors.New("account inventory failed on the host")
	}
	return parseSSHAccountInventory(out.Bytes())
}

type limitedBuffer struct {
	buf   *bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.limit {
		return 0, errors.New("account inventory exceeds its bound")
	}
	return l.buf.Write(p)
}

// sshInventorySectionOrder is the fixed order of the script's sections; the
// parser accepts each once and in this order (C0401).
var sshInventorySectionOrder = map[string]int{"passwd": 1, "group": 2, "sudoers": 3, "sshd": 4, "keys": 5, "sudo-list": 6, "end": 7}

// sshInventoryContentPrefix marks a line of a host file's content (C0401).
const sshInventoryContentPrefix = "| "

// sshInventoryMaxLine bounds one line; a longer one is skipped, not fatal.
const sshInventoryMaxLine = 64 << 10

// parseSSHAccountInventory reads the framed sections; authorized keys are
// reduced to type and fingerprint here and their bytes dropped.
func parseSSHAccountInventory(raw []byte) (SSHAccountInventory, error) {
	var inv SSHAccountInventory
	section, ended, listed := "", false, ""
	last := 0
	accounts := map[string]bool{}
	var sudoers *SSHSudoersFile
	var keys *SSHAccountKeys
	reader := bufio.NewReaderSize(bytes.NewReader(raw), sshInventoryMaxLine)
	for !ended {
		line, err := readInventoryLine(reader)
		if err == io.EOF {
			break
		}
		if err != nil {
			return SSHAccountInventory{}, errors.New("account inventory output is malformed")
		}
		if line == nil {
			continue // an over-long line is skipped, not a failed scan
		}
		text := string(line)
		if name, ok := strings.CutPrefix(text, "=== "); ok {
			order, known := sshInventorySectionOrder[name]
			if !known || order <= last {
				return SSHAccountInventory{}, errors.New("account inventory output is malformed")
			}
			last = order
			section, sudoers, keys, listed = name, nil, nil, ""
			if name == "end" {
				ended = true
			}
			continue
		}
		switch section {
		case "sudo-list":
			if account, ok := strings.CutPrefix(text, "--- "); ok {
				if inv.SudoList == nil {
					inv.SudoList = map[string][]string{}
				}
				listed = ""
				if !strings.HasSuffix(account, " unlisted") {
					listed = account
					inv.SudoList[account] = []string{}
				}
				continue
			}
			if listed != "" && strings.TrimSpace(text) != "" {
				inv.SudoList[listed] = append(inv.SudoList[listed], text)
			}
		case "sshd":
			if files, ok := strings.CutPrefix(text, "files "); ok {
				inv.KeyFiles = strings.Fields(files)
			} else if text == "command" {
				inv.KeysCommand = true
			}
		case "passwd":
			if text != "" {
				inv.Passwd = append(inv.Passwd, text)
				name, _, _ := strings.Cut(text, ":")
				accounts[name] = true
			}
		case "group":
			if text != "" {
				inv.Group = append(inv.Group, text)
			}
		case "sudoers":
			if content, ok := strings.CutPrefix(text, sshInventoryContentPrefix); ok {
				if sudoers != nil && content != "" {
					sudoers.Lines = append(sudoers.Lines, content)
				}
				continue
			}
			if path, ok := strings.CutPrefix(text, "--- "); ok {
				readable := !strings.HasSuffix(path, " unreadable")
				inv.Sudoers = append(inv.Sudoers, SSHSudoersFile{Path: strings.TrimSuffix(path, " unreadable"), Readable: readable})
				sudoers = &inv.Sudoers[len(inv.Sudoers)-1]
			}
		case "keys":
			if content, ok := strings.CutPrefix(text, sshInventoryContentPrefix); ok {
				if keys == nil || strings.TrimSpace(content) == "" || strings.HasPrefix(strings.TrimSpace(content), "#") {
					continue
				}
				public, _, options, _, err := ssh.ParseAuthorizedKey([]byte(content))
				if err != nil {
					continue
				}
				keys.Keys = append(keys.Keys, SSHAuthorizedKey{Type: public.Type(), Fingerprint: ssh.FingerprintSHA256(public), Restricted: len(options) > 0})
				continue
			}
			if account, ok := strings.CutPrefix(text, "--- "); ok {
				readable := !strings.HasSuffix(account, " unreadable")
				name := strings.TrimSuffix(account, " unreadable")
				if !accounts[name] {
					keys = nil // a record for an account the host does not have
					continue
				}
				inv.Keys = append(inv.Keys, SSHAccountKeys{Account: name, Readable: readable})
				keys = &inv.Keys[len(inv.Keys)-1]
			}
		}
	}
	if !ended {
		return SSHAccountInventory{}, errors.New("account inventory output is incomplete")
	}
	return inv, nil
}

// readInventoryLine returns the next line without its newline, or nil for a
// line longer than the bound (consumed and dropped).
func readInventoryLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = r.ReadSlice('\n')
		}
		if err != nil && err != io.EOF {
			return nil, err
		}
		return nil, nil
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	if err == io.EOF && len(line) == 0 {
		return nil, io.EOF
	}
	return bytes.TrimSuffix(line, []byte("\n")), nil
}
