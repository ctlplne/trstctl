// SPDX-License-Identifier: BUSL-1.1

// Command panos-standin runs a stand-in Palo Alto firewall with a web server
// behind it, to try an inspection rollout without a firewall. It listens on this
// machine only. The XML API is the part that internal/connector/paloalto/
// paloaltotest models; ASSUMPTIONS.md beside it lists what no firewall has
// confirmed.
//
//	go run ./tools/panos-standin -dir /tmp/standin
//
// It writes api-key, root.pem and the server's certificate into -dir, and reads
// server.pem and server-key.pem from there again whenever they change, as a web
// server does on a renewal.
package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certtest"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/netsec"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	dir := flag.String("dir", "", "folder for the API key and the certificates (required)")
	apiAddr := flag.String("api", "127.0.0.1:64200", "address of the firewall's XML API (plain HTTP, this machine only)")
	trafficAddr := flag.String("traffic", "127.0.0.1:64201", "address that clients connect to, through the firewall")
	serverAddr := flag.String("server", "127.0.0.1:64202", "address of the web server behind it")
	name := flag.String("name", "web.example.test", "name of the web server")
	version := flag.String("version", "11.1.4", "PAN-OS version to behave as")
	flag.Parse()
	if *dir == "" {
		return fmt.Errorf("name a folder with -dir")
	}
	for _, address := range []string{*apiAddr, *trafficAddr, *serverAddr} {
		host, _, err := net.SplitHostPort(address)
		if err != nil || host != "localhost" && !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("%s: the stand-in listens on this machine only", address)
		}
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}

	random, err := crypto.NewTransferPassphrase()
	if err != nil {
		return err
	}
	apiKey := []byte(hex.EncodeToString(random))
	issuer, err := certtest.NewIssuer()
	if err != nil {
		return err
	}
	chain, key, err := issuer.Server(*name)
	if err != nil {
		return err
	}
	for file, content := range map[string][]byte{"api-key": apiKey, "root.pem": issuer.RootPEM, "server.pem": chain, "server-key.pem": key} {
		if err := os.WriteFile(filepath.Join(*dir, file), content, 0o600); err != nil {
			return err
		}
	}

	server, err := infratest.StartEchoServer(*serverAddr, chain, key)
	if err != nil {
		return err
	}
	defer server.Close()
	firewall := paloaltotest.NewDevice(apiKey, paloaltotest.Options{Version: *version})
	defer firewall.Close()
	api := &http.Server{Addr: *apiAddr, Handler: firewall.Handler(), ReadHeaderTimeout: 10 * time.Second}
	listener, err := net.Listen("tcp", *apiAddr)
	if err != nil {
		return err
	}
	go func() { _ = api.Serve(listener) }()
	defer func() { _ = api.Close() }()

	if err := setUp(firewall, "http://"+listener.Addr().String(), apiKey, chain, key); err != nil {
		return err
	}
	_, destination, err := net.SplitHostPort(*serverAddr)
	if err != nil {
		return err
	}
	proxy, traffic, err := firewall.StartTraffic(*trafficAddr, server.Addr(), "vsys1", "127.0.0.1")
	if err != nil {
		return err
	}
	defer proxy.Close()

	log.Printf("firewall API  http://%s  (API key in %s, administrator %q, decryption rule \"inbound-web\" in vsys1)",
		listener.Addr(), filepath.Join(*dir, "api-key"), paloaltotest.Administrator)
	log.Printf("clients       %s for %s, trusting %s", traffic, *name, filepath.Join(*dir, "root.pem"))
	log.Printf("web server    port %s, certificate from %s", destination, filepath.Join(*dir, "server.pem"))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	served, logged := chain, 0
	for {
		select {
		case <-stop:
			return nil
		case <-tick.C:
		}
		next, errChain := os.ReadFile(filepath.Join(*dir, "server.pem"))      // #nosec G304 -- the folder that the person named (CWE-22)
		nextKey, errKey := os.ReadFile(filepath.Join(*dir, "server-key.pem")) // #nosec G304 -- the folder that the person named (CWE-22)
		if errChain == nil && errKey == nil && !bytes.Equal(next, served) && server.SetCertificate(next, nextKey) == nil {
			served = next
			log.Print("web server: new certificate loaded")
		}
		for entries := firewall.Logs(); logged < len(entries); logged++ {
			e := entries[logged]
			outcome := "inspected"
			if e.Error != "" {
				outcome = e.Error
			}
			log.Printf("decryption log: rule %s, %s, serial %s: %s", e.Rule, e.ServerName, e.Serial, outcome)
		}
	}
}

// setUp does what the firewall's administrator did by hand before: import the
// server's certificate and key, and make the decryption rule.
func setUp(firewall *paloaltotest.Server, url string, apiKey, chain, key []byte) error {
	c := paloalto.New(url, apiKey)
	defer c.Close()
	if _, err := connector.Run(context.Background(), c, connector.NewHTTPOps(netsec.InsecureLoopbackClient(30*time.Second)),
		connector.NewDeployment("by-hand", chain, key)); err != nil {
		return err
	}
	return firewall.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: "inbound-web", Destination: []string{"127.0.0.1"},
		Certificates: []string{"by-hand"}, LogSuccess: true})
}
