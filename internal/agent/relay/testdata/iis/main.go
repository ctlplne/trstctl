// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(10)
	}
	root := filepath.Dir(exe)
	if strings.HasPrefix(filepath.Base(exe), "powershell") {
		scan := bufio.NewScanner(os.Stdin)
		if !scan.Scan() {
			os.Exit(11)
		}
		fp := scan.Text()
		if len(fp) != 64 || scan.Scan() {
			os.Exit(12)
		}
		for _, ext := range []string{".pfx", ".pw"} {
			s, e := os.Stat(filepath.Join(root, "stage", fp+ext))
			if e != nil || s.Size() == 0 {
				os.Exit(13)
			}
		}
		log, err := os.OpenFile(filepath.Join(root, "imports"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
		if err != nil {
			os.Exit(21)
		}
		if _, err := fmt.Fprintln(log, fp); err != nil {
			os.Exit(22)
		}
		if err := log.Close(); err != nil {
			os.Exit(23)
		}
		if len(os.Args) != 5 {
			os.Exit(14)
		}
		f := filepath.Join(root, "script")
		if first, e := os.ReadFile(f); e == nil && string(first) != os.Args[4] {
			os.Exit(15)
		}
		if strings.Contains(os.Args[4], fp) || os.WriteFile(f, []byte(os.Args[4]), 0600) != nil {
			os.Exit(16)
		}
		return
	}
	if len(os.Args) != 8 || os.Args[1] != "http" || os.Args[3] != "sslcert" || os.Args[4] != "ipport=127.0.0.1:18443" {
		os.Exit(17)
	}
	store := filepath.Join(root, "bound")
	_, err = os.Stat(store)
	if (os.Args[2] == "update" && err != nil) || (os.Args[2] == "add" && err == nil) {
		os.Exit(18)
	}
	if os.Args[2] != "add" && os.Args[2] != "update" {
		os.Exit(19)
	}
	if os.WriteFile(store, []byte(os.Args[5]), 0600) != nil {
		os.Exit(20)
	}
}
