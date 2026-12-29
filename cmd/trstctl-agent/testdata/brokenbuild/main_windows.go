// SPDX-License-Identifier: BUSL-1.1

//go:build windows

// A stand-in for a signed agent build that does not work, for the upgrade
// guard's proof on Windows. It names its release like the agent does, runs as
// the agent's service and then either ends by itself or never connects.
package main

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
)

var version, mode string

type service struct{}

func (service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	var crash <-chan time.Time
	if mode == "crashes" {
		crash = time.After(2 * time.Second)
	}
	for {
		select {
		case <-crash:
			os.Exit(1)
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				status <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				return false, 0
			}
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("trstctl-agent " + version + " (stand-in)")
		return
	}
	if err := svc.Run("trstctlAgent", service{}); err != nil {
		os.Exit(1)
	}
}
